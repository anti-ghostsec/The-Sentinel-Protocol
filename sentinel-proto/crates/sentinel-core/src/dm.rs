//! Direct messages (spec §6.3, §10.2): Olm Double Ratchet via vodozemac
//! (Matrix's audited implementation) + sealed-sender inbox delivery.
//!
//! - Sessions: X3DH-style setup from the recipient's contact card
//!   (one-time / fallback prekeys), then the Double Ratchet (forward secrecy
//!   and post-compromise security).
//! - Deniable: messages are authenticated by the ratchet's MACs, never by
//!   long-term signatures. The *first* message carries the sender's contact
//!   card with a **deniable MAC**: a key from Diffie-Hellman between the
//!   sender's identity key and the recipient's inbox key. Only the two of
//!   them can compute it, so it convinces the recipient — and proves nothing
//!   to anyone else, because the recipient could have made it.
//! - Sealed sender: each Olm message is encrypted again to the recipient's
//!   inbox X25519 key with a fresh ephemeral key and deposited under a
//!   rotating inbox ID. The Pillar sees neither sender nor recipient.
//!
//! - Post-quantum: the sealed-sender layer around every Olm message is a
//!   hybrid (X25519 + ML-KEM-768) when the recipient's card has an ML-KEM
//!   key, so a recording of today's traffic can't be read by tomorrow's
//!   quantum computer without also breaking ML-KEM. The inbox ML-KEM key is
//!   derived from the inbox secret per 30-day period and rotates with it.
//!   (Olm inside is still classical; it adds forward secrecy.)

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use vodozemac::olm::{Account, OlmMessage, Session, SessionConfig};
use vodozemac::Curve25519PublicKey;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::social::ContactCard;

/// One-time prekeys kept published in a contact card.
/// Maximum deposited blob size.
pub const MAX_BLOB: usize = 64 * 1024;
/// Proof-of-work for inbox deposits (anti-spam without identity).
pub const DEPOSIT_POW_DOMAIN: &str = "sentinel/v0/deposit-pow";
pub const DEPOSIT_POW_BITS: u32 = 14;
/// Sealed payloads are padded to one of these sizes, so the Pillar can't
/// tell kinds of messages apart by size: a first message (it carries the
/// sender's contact card, about 13 KB more) and an ordinary one (with its
/// reply details) both come out at 24 KiB; short ones without reply
/// details at 2 KiB. Bigger ones are padded to a multiple of `PAD`.
const PAD_BUCKETS: &[usize] = &[2 * 1024, 24 * 1024, 40 * 1024, 60 * 1024];
const PAD: usize = 4096;

/// The padded size for a payload of `len` bytes.
fn padded_len(len: usize) -> usize {
    PAD_BUCKETS.iter().copied().find(|b| *b >= len).unwrap_or(len.div_ceil(PAD) * PAD)
}

/// New sessions use version 2: full 32-byte message MACs (version 1
/// truncates them to 8 bytes, for libolm, which nothing here talks to).
pub fn session_config() -> SessionConfig {
    SessionConfig::version_2()
}

/// Version 3 messages are version 1 sessions (older apps): still accepted.
const MAC_TRUNCATED_VERSION: u8 = 3;

/// Day number for inbox rotation.
pub fn today() -> u64 {
    crate::social::coarse_minute() / (60 * 24)
}

/// Days of future inbox IDs published in a card / reply info.
pub const INBOX_DAYS_AHEAD: u64 = 30;

/// Daily fetch token: only the inbox owner can compute it.
pub fn fetch_token(fetch_secret: &[u8; 32], day: u64) -> [u8; 32] {
    let mut m = fetch_secret.to_vec();
    m.extend_from_slice(&day.to_le_bytes());
    blake3::derive_key("sentinel/v0/inbox-fetch-token", &m)
}

/// Inbox ID = H(fetch token). Senders know IDs (from the card) but can't
/// derive the token, so Pillars can require the token to list an inbox.
pub fn inbox_id_from_token(token: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("sentinel/v0/inbox-id", token)
}

pub fn inbox_id(fetch_secret: &[u8; 32], day: u64) -> [u8; 32] {
    inbox_id_from_token(&fetch_token(fetch_secret, day))
}

/// My inbox IDs from yesterday through `INBOX_DAYS_AHEAD` days ahead.
pub fn upcoming_inbox_ids(fetch_secret: &[u8; 32]) -> Vec<(u64, [u8; 32])> {
    let t = today();
    (t.saturating_sub(1)..=t + INBOX_DAYS_AHEAD).map(|d| (d, inbox_id(fetch_secret, d))).collect()
}

/// Which of a contact's published inbox IDs to deliver to today.
pub fn deliver_to(ids: &[(u64, [u8; 32])]) -> Option<[u8; 32]> {
    let t = today();
    ids.iter().find(|(d, _)| *d == t).or_else(|| ids.iter().filter(|(d, _)| *d + 1 >= t && *d <= t).max_by_key(|(d, _)| *d)).map(|(_, id)| *id)
}

/// Delivery details sent inside every message so the other side always has
/// fresh inbox IDs for replies.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ReplyInfo {
    pub pillar: String,
    pub inbox_pub: [u8; 32],
    pub inbox_ids: Vec<(u64, [u8; 32])>,
    /// This period's inbox ML-KEM key (it rotates every 30 days).
    #[serde(default)]
    pub inbox_kem: Option<Vec<u8>>,
    /// The same period's ML-KEM-1024 key (preferred by apps that know it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_kem1024: Option<Vec<u8>>,
}

/* ---- Mailbox shards (spec §10.2, threat #48) ----
 *
 * Deposits are filed under a 16-bit *shard* of the recipient's rotating
 * inbox ID (or a room box ID), never the ID itself. Readers fetch every
 * deposit whose shard starts with a short prefix and try to decrypt each one
 * (sealed sender: someone else's blob fails at once). The Pillar learns only
 * that someone fetched a prefix shared by many people, so it can't tell
 * when a particular person is online or count their messages. The prefix
 * length ("depth") is set by the Pillar from its traffic: 0 on a small
 * network, so everyone fetches everything.
 */

/// The 16-bit shard of an inbox or room-box ID.
pub fn shard_of(id: &[u8; 32]) -> u16 {
    u16::from_be_bytes([id[0], id[1]])
}

/// The first `bits` bits of a shard (0 bits = everything).
pub fn prefix_of(shard: u16, bits: u8) -> u16 {
    if bits == 0 { 0 } else { shard >> (16 - bits.min(16) as u32) }
}

pub fn prefix_matches(shard: u16, bits: u8, prefix: u16) -> bool {
    prefix_of(shard, bits) == prefix
}

/// Most prefix bits a reader uses. The reader picks its depth from the
/// volume it downloads, which a Pillar controls (it can pad its answers);
/// this fixed limit keeps every prefix shared by at least 1/16 of the
/// Pillar's mailboxes, whatever a Pillar does.
pub const MAX_READ_DEPTH: u8 = 4;

/// Padding prefixes a reader adds per Pillar and day: between these two.
const PAD_MIN: usize = 4;
const PAD_MAX: usize = 8;

/// The day's padding prefixes for one Pillar and depth: chosen from
/// `pad_secret` (a key only this reader has), the Pillar, the day and the
/// depth, and nothing else. How many (4 to 8) is secret too.
pub fn padding_prefixes(pad_secret: &[u8; 32], pillar: &str, day: u64, bits: u8) -> std::collections::BTreeSet<u16> {
    let mut pad = std::collections::BTreeSet::new();
    if bits == 0 {
        return pad;
    }
    let space = 1usize << bits.min(16);
    let mut seed = blake3::Hasher::new_keyed(pad_secret);
    seed.update(b"sentinel/v2/mailbox-padding");
    seed.update(&day.to_le_bytes());
    seed.update(&[bits]);
    seed.update(pillar.as_bytes());
    let mut stream = seed.finalize_xof();
    let mut b = [0u8; 2];
    stream.fill(&mut b);
    let count = (PAD_MIN + u16::from_le_bytes(b) as usize % (PAD_MAX - PAD_MIN + 1)).min(space);
    while pad.len() < count {
        stream.fill(&mut b);
        pad.insert((u16::from_le_bytes(b) as usize % space) as u16);
    }
    pad
}

/// The prefixes a reader fetches: the day's padding (see
/// [`padding_prefixes`]) with its real ones added on top. The padding
/// doesn't depend on the real prefixes, so all day the same set is asked
/// for: a real prefix added during the day shows as one more entry and
/// changes nothing else, and as the amount of padding is secret, the size
/// of the set doesn't tell how many are real.
pub fn padded_prefixes(pad_secret: &[u8; 32], pillar: &str, day: u64, bits: u8, real: &std::collections::BTreeSet<u16>) -> std::collections::BTreeSet<u16> {
    let mut set = padding_prefixes(pad_secret, pillar, day, bits);
    set.extend(real.iter().copied());
    set
}

/// Deposit proof-of-work grows with size (a shard flooded with big junk
/// blobs costs the flooder, not just the readers).
pub fn deposit_bits(len: usize) -> u32 {
    let units = len.div_ceil(8192).max(1);
    DEPOSIT_POW_BITS + (usize::BITS - 1 - units.leading_zeros())
}

pub fn deposit_pow_data(shard: u16, blob: &[u8]) -> Vec<u8> {
    let mut d = shard.to_be_bytes().to_vec();
    d.extend_from_slice(blake3::hash(blob).as_bytes());
    d
}

/// The payload inside an Olm message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DmPayload {
    /// Sender's Sentinel identity (author key).
    pub from: [u8; 32],
    pub name: String,
    pub text: String,
    pub minute: u64,
    /// First messages: the sender's contact card (so the recipient can reply).
    #[serde(default)]
    pub card: Option<ContactCard>,
    /// Deniable MAC binding `from` to `card` for this recipient.
    #[serde(default)]
    pub card_mac: Option<[u8; 32]>,
    /// Fresh delivery details for replies (every message).
    #[serde(default)]
    pub reply: Option<ReplyInfo>,
    /// Disappearing-message timer: both sides delete the message this many
    /// days after it was sent.
    #[serde(default)]
    pub expire_days: Option<u16>,
    /// Credits sent with this message (the recipient swaps them at once).
    #[serde(default)]
    pub credits: Vec<crate::credits::Bundle>,
    /// Buying access to one of the recipient's rooms with `credits`.
    #[serde(default)]
    pub purchase: Option<RoomPurchase>,
    /// A room invite granted in return (sent by the room's creator).
    #[serde(default)]
    pub grant: Option<String>,
    /// Approved followers (spec §8.4): a request, or the key for the
    /// sender's approved-followers posts.
    #[serde(default)]
    pub circle: Option<CircleMsg>,
    /// Between my own devices only (sender and recipient are the same
    /// account): keep the other device up to date.
    #[serde(default)]
    pub sync: Option<DeviceSync>,
    /// Asking the recipient's app to delete messages of this conversation
    /// (`text` is then empty and nothing is shown).
    #[serde(default)]
    pub delete: Option<DeleteRequest>,
    /// The sender's profile picture, so people who talk to them see it
    /// without following them. (Left out when there is none.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<crate::media::MediaRef>,
}

/// Messages to delete: all of a conversation, or these ones (by
/// `message_key`: both sides compute the same key for a message).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct DeleteRequest {
    pub all: bool,
    #[serde(default)]
    pub keys: Vec<(u64, [u8; 8])>,
}

/// A message's key on both sides: its minute and a hash of its text.
pub fn message_key(minute: u64, text: &str) -> (u64, [u8; 8]) {
    let h = blake3::derive_key("sentinel/v1/message-key", text.as_bytes());
    (minute, h[..8].try_into().expect("8"))
}

/// What one of my devices tells my others (inside an end-to-end encrypted
/// message to themselves).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum DeviceSync {
    /// I sent this message's text to `peer` (shown on my other devices).
    Sent { peer: [u8; 32] },
    /// `peer` sent me this message's text (they may not know all my devices).
    Received { peer: [u8; 32], name: String },
    /// I followed someone (their follow link) or stopped.
    Follow { link: String },
    Unfollow { author: [u8; 32] },
    /// I joined a room (its invite link).
    Room { link: String },
    /// I muted or blocked someone (or undid it).
    Hide { author: [u8; 32], block: bool, on: bool },
    /// I deleted messages: of a conversation (`peer`), of a room (`room`),
    /// or everything (neither). `keys` empty = all of them.
    Delete {
        peer: Option<[u8; 32]>,
        room: Option<[u8; 32]>,
        #[serde(default)]
        keys: Vec<(u64, [u8; 8])>,
        #[serde(default)]
        room_keys: Vec<(String, u32)>,
    },
}

/// Approved followers messages.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum CircleMsg {
    /// "Please approve me as a follower."
    Request,
    /// The current key for the sender's approved-followers posts.
    Grant { epoch: u32, key: [u8; 32] },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RoomPurchase {
    pub room_id: [u8; 32],
}

/// What travels inside the sealed-sender layer.
#[derive(Serialize, Deserialize)]
struct Wire {
    sender_identity: [u8; 32],
    olm_type: u8,
    /// The Olm message, wrapped by the post-quantum ratchet when `pq` has
    /// a ciphertext.
    olm: Vec<u8>,
    pad: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq: Option<crate::pqratchet::Header>,
}

/// A received message with the sealed-sender layer removed.
pub struct Incoming {
    olm_type: u8,
    body: Vec<u8>,
    pq: Option<crate::pqratchet::Header>,
}

/// What ties the post-quantum ratchet's messages to one conversation.
fn ratchet_bind(sender: &[u8; 32], recipient: &[u8; 32]) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(sender);
    b[32..].copy_from_slice(recipient);
    b
}

fn cbor<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("in-memory CBOR encoding cannot fail");
    out
}

fn card_mac_key(shared: &[u8; 32], sender: &[u8; 32], recipient_inbox: &[u8; 32]) -> [u8; 32] {
    let mut m = shared.to_vec();
    m.extend_from_slice(sender);
    m.extend_from_slice(recipient_inbox);
    blake3::derive_key("sentinel/v0/deniable-card-mac", &m)
}

/// Deniable authentication of my card for one recipient: MAC under
/// DH(my identity key as X25519, their inbox key). The recipient can compute
/// the same value, so it is no evidence to a third party.
pub fn card_mac(author: &ed25519_dalek::SigningKey, recipient_inbox: &[u8; 32], card: &ContactCard) -> [u8; 32] {
    let secret = StaticSecret::from(author.to_scalar_bytes());
    let shared = secret.diffie_hellman(&PublicKey::from(*recipient_inbox));
    let key = card_mac_key(shared.as_bytes(), &author.verifying_key().to_bytes(), recipient_inbox);
    *blake3::keyed_hash(&key, &cbor(card)).as_bytes()
}

/// Recipient side of `card_mac`.
pub fn check_card_mac(inbox_secret: &[u8; 32], sender: &[u8; 32], card: &ContactCard, mac: &[u8; 32]) -> bool {
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(sender) else { return false };
    // A small-order key gives the same (zero) secret with anyone.
    if vk.is_weak() {
        return false;
    }
    let secret = StaticSecret::from(*inbox_secret);
    let my_pub = PublicKey::from(&secret);
    let shared = secret.diffie_hellman(&PublicKey::from(vk.to_montgomery().to_bytes()));
    if !shared.was_contributory() {
        return false;
    }
    let key = card_mac_key(shared.as_bytes(), sender, my_pub.as_bytes());
    let want = blake3::keyed_hash(&key, &cbor(card));
    // Constant time (blake3::Hash implements it).
    want == blake3::Hash::from(*mac)
}

/// Fill the account with prekeys and describe it as a contact card.
/// The 30-day period an inbox ML-KEM key belongs to.
pub fn kem_period(day: u64) -> u64 {
    day / 30
}

/// Periods of inbox ML-KEM keys still opened (a card can be a while old).
const KEM_PERIODS_KEPT: u64 = 4;

/// The inbox ML-KEM key for `period`. It comes from the fetch secret,
/// which never leaves this device, and not from the inbox X25519 secret:
/// that one's public half is in every card, so whoever can break X25519
/// would get the ML-KEM key with it and the hybrid would protect nothing.
pub fn inbox_kem_seed(fetch_secret: &[u8; 32], period: u64) -> zeroize::Zeroizing<[u8; 64]> {
    let root = zeroize::Zeroizing::new(blake3::derive_key("sentinel/v1/inbox-kem-secret", fetch_secret));
    crate::pq::kem_seed_from("sentinel/v1/inbox-kem", &root, period)
}

/// The ML-KEM key cards carried before `inbox_kem_seed` (derived from the
/// inbox X25519 secret). Still opened, for messages sealed to old cards.
fn legacy_inbox_kem_seed(inbox_secret: &[u8; 32], period: u64) -> zeroize::Zeroizing<[u8; 64]> {
    crate::pq::kem_seed_from("sentinel/v0/inbox-kem", inbox_secret, period)
}

/// This period's inbox ML-KEM key (for my card).
pub fn inbox_kem_public(fetch_secret: &[u8; 32]) -> Vec<u8> {
    crate::pq::kem_public(&inbox_kem_seed(fetch_secret, kem_period(today())))
}

/// This period's inbox ML-KEM-1024 key (same seed; for reply details).
pub fn inbox_kem1024_public(fetch_secret: &[u8; 32]) -> Vec<u8> {
    crate::pq::kem1024_public(&inbox_kem_seed(fetch_secret, kem_period(today())))
}

/// Describe the account as a contact card.
///
/// The card carries the fallback key and no one-time keys: those are
/// handed out one at a time by my Pillar (see `prekey_bundle`), since a
/// card goes to many people and a one-time key works for one of them.
/// Keys are never marked as published: vodozemac only shows the fallback
/// key while it is unpublished, and a card made after that would get a
/// new one, dropping the key cards already handed out depend on.
pub fn make_card(account: &mut Account, inbox_pub: [u8; 32], inbox_kem: Option<Vec<u8>>, fetch_secret: [u8; 32], pillar: String) -> ContactCard {
    if account.fallback_key().is_empty() {
        account.generate_fallback_key();
    }
    let t = today();
    ContactCard {
        olm_identity: account.curve25519_key().to_bytes(),
        one_time_keys: Vec::new(),
        fallback_key: account.fallback_key().values().next().map(|k| k.to_bytes()),
        inbox_pub,
        inbox_ids: upcoming_inbox_ids(&fetch_secret),
        pillar,
        minute: crate::social::coarse_minute(),
        inbox_kem,
        inbox_kem1024: None,
        prekey_days: (t.saturating_sub(1)..t + PREKEY_DAYS_AHEAD).map(|d| (d, prekey_signer(&fetch_secret, d).verifying_key().to_bytes())).collect(),
    }
}

/* ---- one-time keys handed out by my Pillar ---- */

/// One-time keys kept ready per day.
pub const PREKEYS_PER_DAY: usize = 10;
/// Days of bundle keys a card lists (from yesterday).
pub const PREKEY_DAYS_AHEAD: u64 = 7;
/// One entry of a bundle: the one-time key and my signature over it.
pub const PREKEY_ENTRY: usize = 32 + 64;
/// Most entries in one bundle.
pub const MAX_PREKEYS: usize = 16;
pub const PREKEY_PUT_POW_DOMAIN: &str = "sentinel/v1/prekey-put";
pub const PREKEY_PUT_POW_BITS: u32 = 16;
pub const PREKEY_CLAIM_POW_DOMAIN: &str = "sentinel/v1/prekey-claim";
pub const PREKEY_CLAIM_POW_BITS: u32 = 14;

/// The key that signs day `day`'s one-time keys. Its public half names the
/// bundle on the Pillar: a different, unlinkable name every day, which
/// only people holding my card can compute, and only I can fill.
pub fn prekey_signer(fetch_secret: &[u8; 32], day: u64) -> ed25519_dalek::SigningKey {
    let mut m = zeroize::Zeroizing::new(fetch_secret.to_vec());
    m.extend_from_slice(&day.to_le_bytes());
    ed25519_dalek::SigningKey::from_bytes(&blake3::derive_key("sentinel/v1/prekey-signer", &m))
}

fn prekey_message(key: &[u8; 32]) -> Vec<u8> {
    let mut m = b"sentinel/v1/prekey".to_vec();
    m.extend_from_slice(key);
    m
}

/// Bundle entries for these one-time keys (`PREKEY_ENTRY` bytes each).
pub fn prekey_bundle(signer: &ed25519_dalek::SigningKey, keys: &[[u8; 32]]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let mut out = Vec::with_capacity(keys.len() * PREKEY_ENTRY);
    for k in keys {
        out.extend_from_slice(k);
        out.extend_from_slice(&signer.sign(&prekey_message(k)).to_bytes());
    }
    out
}

/// The one-time key in a bundle entry, if `bundle` (the bundle's name, a
/// verifying key) signed it. Pillars check uploads with this, and senders
/// check what a Pillar hands them.
pub fn check_prekey(bundle: &[u8; 32], entry: &[u8]) -> Option<[u8; 32]> {
    if entry.len() != PREKEY_ENTRY {
        return None;
    }
    let key: [u8; 32] = entry[..32].try_into().ok()?;
    let sig = ed25519_dalek::Signature::from_bytes(entry[32..].try_into().ok()?);
    let vk = ed25519_dalek::VerifyingKey::from_bytes(bundle).ok()?;
    vk.verify_strict(&prekey_message(&key), &sig).ok()?;
    Some(key)
}

/// The bundle to claim a one-time key from for `card` today, if it lists one.
pub fn prekey_bundle_of(card: &ContactCard) -> Option<[u8; 32]> {
    let t = today();
    card.prekey_days.iter().find(|(d, _)| *d == t).map(|(_, b)| *b)
}

pub fn prekey_put_pow_data(bundle: &[u8; 32], entries: &[u8]) -> Vec<u8> {
    let mut m = bundle.to_vec();
    m.extend_from_slice(blake3::hash(entries).as_bytes());
    m
}

pub fn prekey_claim_pow_data(bundle: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
    let mut m = bundle.to_vec();
    m.extend_from_slice(salt);
    m
}

/// Days between fallback key changes. The account keeps the previous key
/// until the next change, so a card stays openable for this long after the
/// key it carries is replaced: a card's inbox IDs last 31 days and a
/// deposit waits 7 more, so 40 covers every message sent to a card.
pub const FALLBACK_ROTATE_DAYS: u64 = 40;

/// Replace the fallback key if it is `FALLBACK_ROTATE_DAYS` old (made on
/// `made_day`; 0 = before rotation existed). Returns whether it changed;
/// the caller then publishes a new card.
pub fn rotate_fallback_if_due(account: &mut Account, made_day: u64, today: u64) -> bool {
    if today.saturating_sub(made_day) < FALLBACK_ROTATE_DAYS {
        return false;
    }
    account.generate_fallback_key();
    true
}

/// Start a session to `card`: on `claimed`, a one-time key its Pillar
/// handed to me alone (checked with `check_prekey`), or else on its
/// fallback key (or a random one-time key from a card without one).
///
/// A card is given to many people, and a one-time key works only for the
/// first of them: two senders picking the same one from the card meant the
/// second one's messages could never be opened, all of them, until a reply
/// that never came. So one-time keys come from the Pillar, one each, and
/// the fallback key, which works for everyone, covers the rest; first
/// messages on it, until a reply, rest on a key that is deleted only when
/// it is replaced.
pub fn outbound_session(account: &Account, card: &ContactCard, claimed: Option<[u8; 32]>) -> Option<Session> {
    let identity = Curve25519PublicKey::from_bytes(card.olm_identity);
    let otk = match claimed.or(card.fallback_key) {
        Some(k) => k,
        None if !card.one_time_keys.is_empty() => {
            let i = (u32::from_le_bytes(crate::random_bytes::<4>()) as usize) % card.one_time_keys.len();
            card.one_time_keys[i]
        }
        None => return None,
    };
    account.create_outbound_session(session_config(), identity, Curve25519PublicKey::from_bytes(otk)).ok()
}

/// Encrypt a payload with an Olm session and seal it for the recipient's
/// inbox. Returns the blob to deposit.
pub fn encrypt(account: &Account, session: &mut Session, payload: &DmPayload, card: &ContactCard) -> Option<Vec<u8>> {
    seal_olm(account, session, None, payload, card)
}

/// `encrypt`, with the conversation's post-quantum ratchet around the Olm
/// message (see `pqratchet`).
pub fn encrypt_with(account: &Account, session: &mut Session, ratchet: &mut crate::pqratchet::PqRatchet, payload: &DmPayload, card: &ContactCard) -> Option<Vec<u8>> {
    seal_olm(account, session, Some(ratchet), payload, card)
}

fn seal_olm(account: &Account, session: &mut Session, ratchet: Option<&mut crate::pqratchet::PqRatchet>, payload: &DmPayload, card: &ContactCard) -> Option<Vec<u8>> {
    let msg = session.encrypt(cbor(payload)).ok()?;
    let (t, bytes) = msg.to_parts();
    let sender_identity = account.curve25519_key().to_bytes();
    let (pq, olm) = match ratchet {
        Some(r) => {
            let (h, body) = r.seal(today(), &ratchet_bind(&sender_identity, &card.olm_identity), &bytes);
            (Some(h), body)
        }
        None => (None, bytes),
    };
    let mut wire = Wire { sender_identity, olm_type: t as u8, olm, pad: Vec::new(), pq };
    pad_wire(&mut wire);
    match crate::pq::best_kem(card.inbox_kem1024.as_deref(), card.inbox_kem.as_deref()) {
        Some(k) => crate::pq::seal(PQ_SEAL, &card.inbox_pub, &card.inbox_pub, Some(k), &cbor(&wire)),
        None => Some(seal_to(&card.inbox_pub, &cbor(&wire))),
    }
}

/// Pad to exactly the bucket size. The pad is a CBOR list of numbers: a 0
/// takes one byte and a 24 two, so after the longest run of zeros that
/// fits, a few 24s make up the last bytes (the list's own length field
/// grows with it, which zeros alone can't always match).
fn pad_wire(wire: &mut Wire) {
    wire.pad = Vec::new();
    let target = padded_len(cbor(&*wire).len() + 3);
    let len_with = |w: &mut Wire, n: usize| {
        w.pad = vec![0; n];
        cbor(&*w).len()
    };
    let mut n = target.saturating_sub(cbor(&*wire).len() + 3);
    while n > 0 && len_with(wire, n) > target {
        n -= 1;
    }
    while len_with(wire, n + 1) <= target {
        n += 1;
    }
    let short = target.saturating_sub(len_with(wire, n));
    for b in wire.pad.iter_mut().take(short) {
        *b = 24;
    }
}

const PQ_SEAL: &str = "sentinel/v0/sealed-sender-pq";

/// Sealed box to an X25519 key: ephemeral DH + XChaCha20-Poly1305.
fn seal_to(recipient: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let eph = StaticSecret::from(crate::random_bytes::<32>());
    let eph_pub = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&PublicKey::from(*recipient));
    let key = sealed_key(shared.as_bytes(), eph_pub.as_bytes(), recipient);
    let nonce = crate::random_bytes::<24>();
    let ct = XChaCha20Poly1305::new((&key).into()).encrypt(XNonce::from_slice(&nonce), plaintext).expect("encrypt");
    let mut out = eph_pub.as_bytes().to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

fn sealed_key(shared: &[u8; 32], eph_pub: &[u8; 32], recipient: &[u8; 32]) -> [u8; 32] {
    let mut m = shared.to_vec();
    m.extend_from_slice(eph_pub);
    m.extend_from_slice(recipient);
    blake3::derive_key("sentinel/v0/sealed-sender", &m)
}

/// Remove the sealed-sender layer: (sender's Olm identity, the message).
pub fn unseal(inbox_secret: &[u8; 32], fetch_secret: &[u8; 32], blob: &[u8]) -> Option<([u8; 32], Incoming)> {
    if blob.len() < 32 + 24 + 16 || blob.len() > MAX_BLOB {
        return None;
    }
    let secret = StaticSecret::from(*inbox_secret);
    let my_pub = PublicKey::from(&secret);
    // Hybrid (post-quantum) first: this period's key and a few earlier ones.
    let kem_ct = blob.get(32..34).map(|n| u16::from_le_bytes([n[0], n[1]]) as usize);
    let hybrid = kem_ct == Some(crate::pq::KEM_CT) || kem_ct == Some(crate::pq::KEM1024_CT);
    let opened = hybrid
        .then(|| {
            let now = kem_period(today());
            (0..KEM_PERIODS_KEPT).filter_map(|back| now.checked_sub(back)).find_map(|p| {
                crate::pq::open(PQ_SEAL, my_pub.as_bytes(), inbox_secret, Some(&inbox_kem_seed(fetch_secret, p)), blob)
                    .or_else(|| crate::pq::open(PQ_SEAL, my_pub.as_bytes(), inbox_secret, Some(&legacy_inbox_kem_seed(inbox_secret, p)), blob))
            })
        })
        .flatten();
    // (A classical blob's random nonce can look like a hybrid's length.)
    let plain: zeroize::Zeroizing<Vec<u8>> = match opened {
        Some(p) => p,
        None => {
            let eph_pub: [u8; 32] = blob[..32].try_into().ok()?;
            let shared = secret.diffie_hellman(&PublicKey::from(eph_pub));
            let key = sealed_key(shared.as_bytes(), &eph_pub, my_pub.as_bytes());
            zeroize::Zeroizing::new(XChaCha20Poly1305::new((&key).into()).decrypt(XNonce::from_slice(&blob[32..56]), &blob[56..]).ok()?)
        }
    };
    let wire: Wire = ciborium::from_reader(plain.as_slice()).ok()?;
    Some((wire.sender_identity, Incoming { olm_type: wire.olm_type, body: wire.olm, pq: wire.pq }))
}

pub fn inbox_public(inbox_secret: &[u8; 32]) -> [u8; 32] {
    *PublicKey::from(&StaticSecret::from(*inbox_secret)).as_bytes()
}

/// Decrypt an incoming Olm message, creating a session from a prekey
/// message if needed. Returns (session, payload).
pub fn decrypt(account: &mut Account, existing: Option<Session>, sender_identity: [u8; 32], msg: &Incoming) -> Option<(Session, DmPayload)> {
    decrypt_with(account, existing, &mut crate::pqratchet::PqRatchet::default(), sender_identity, msg)
}

/// `decrypt`, with the conversation's post-quantum ratchet. The ratchet
/// only moves when the Olm message inside is genuine.
pub fn decrypt_with(
    account: &mut Account,
    existing: Option<Session>,
    ratchet: &mut crate::pqratchet::PqRatchet,
    sender_identity: [u8; 32],
    msg: &Incoming,
) -> Option<(Session, DmPayload)> {
    let mut moved = ratchet.clone();
    let olm = match &msg.pq {
        Some(h) => moved.open(today(), &ratchet_bind(&sender_identity, &account.curve25519_key().to_bytes()), h, &msg.body)?,
        None => msg.body.clone(),
    };
    let msg = &OlmMessage::from_parts(msg.olm_type as usize, &olm).ok()?;
    let got = open_olm(account, existing, sender_identity, msg)?;
    *ratchet = moved;
    Some(got)
}

fn open_olm(account: &mut Account, existing: Option<Session>, sender_identity: [u8; 32], msg: &OlmMessage) -> Option<(Session, DmPayload)> {
    let sender = Curve25519PublicKey::from_bytes(sender_identity);
    if let Some(mut s) = existing {
        if let Ok(plain) = s.decrypt(msg) {
            return Some((s, ciborium::from_reader(plain.as_slice()).ok()?));
        }
    }
    match msg {
        OlmMessage::PreKey(pk) => {
            let config = if pk.message().version() == MAC_TRUNCATED_VERSION { SessionConfig::version_1() } else { session_config() };
            let r = account.create_inbound_session(config, sender, pk).ok()?;
            Some((r.session, ciborium::from_reader(r.plaintext.as_slice()).ok()?))
        }
        OlmMessage::Normal(_) => None,
    }
}

/// Check a first message's card: the deniable MAC proves (to me only) that
/// `from` wrote it, and the card's Olm identity must be the one that
/// established the session.
pub fn authenticate_first(payload: &DmPayload, sender_identity: [u8; 32], inbox_secret: &[u8; 32]) -> Option<ContactCard> {
    let card = payload.card.clone()?;
    let mac = payload.card_mac?;
    (check_card_mac(inbox_secret, &payload.from, &card, &mac) && card.olm_identity == sender_identity).then_some(card)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(from: &ed25519_dalek::SigningKey, text: &str, card: &ContactCard, to_inbox: &[u8; 32]) -> DmPayload {
        DmPayload {
            from: from.verifying_key().to_bytes(),
            name: "Alice".into(),
            text: text.into(),
            minute: 1,
            card: Some(card.clone()),
            card_mac: Some(card_mac(from, to_inbox, card)),
            reply: None,
            expire_days: None,
            credits: Vec::new(),
            purchase: None,
            grant: None,
            circle: None,
            sync: None,
            delete: None,
            avatar: None,
        }
    }

    /// Tests keep each party's fetch secret derivable from its inbox secret.
    fn fetch_of(inbox_secret: &[u8; 32]) -> [u8; 32] {
        blake3::derive_key("test fetch secret", inbox_secret)
    }

    fn party(pillar: &str) -> (ed25519_dalek::SigningKey, Account, [u8; 32], ContactCard) {
        let key = crate::identity::generate();
        let mut acc = Account::new();
        let inbox_secret = crate::random_bytes::<32>();
        let fetch = fetch_of(&inbox_secret);
        let card = make_card(&mut acc, inbox_public(&inbox_secret), Some(inbox_kem_public(&fetch)), fetch, pillar.into());
        (key, acc, inbox_secret, card)
    }

    #[test]
    fn the_inbox_ml_kem_key_does_not_come_from_the_x25519_secret() {
        let (a_key, a_acc, _, a_card) = party("a.onion");
        let (_, mut b_acc, b_inbox, mut b_card) = party("b.onion");
        // Knowing the inbox X25519 secret alone gives a different ML-KEM key.
        let period = kem_period(today());
        assert_ne!(b_card.inbox_kem.as_deref(), Some(crate::pq::kem_public(&legacy_inbox_kem_seed(&b_inbox, period)).as_slice()));
        assert_ne!(b_card.inbox_kem.as_deref(), Some(crate::pq::kem_public(&inbox_kem_seed(&b_inbox, period)).as_slice()));
        // A card from before still works: its key is opened as a fallback.
        b_card.inbox_kem = Some(crate::pq::kem_public(&legacy_inbox_kem_seed(&b_inbox, period)));
        let mut sess = outbound_session(&a_acc, &b_card, None).unwrap();
        let blob = encrypt(&a_acc, &mut sess, &first(&a_key, "old card", &a_card, &b_card.inbox_pub), &b_card).unwrap();
        assert_eq!(u16::from_le_bytes([blob[32], blob[33]]) as usize, crate::pq::KEM_CT);
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
        assert_eq!(decrypt(&mut b_acc, None, sender, &msg).unwrap().1.text, "old card");
        // Without the fetch secret, the X25519 secret alone opens nothing new.
        let blob = encrypt(&a_acc, &mut sess, &first(&a_key, "new card", &a_card, &b_card.inbox_pub), &{
            let mut c = b_card.clone();
            c.inbox_kem = Some(inbox_kem_public(&fetch_of(&b_inbox)));
            c
        })
        .unwrap();
        assert!(unseal(&b_inbox, &[9; 32], &blob).is_none());
        assert!(unseal(&b_inbox, &fetch_of(&b_inbox), &blob).is_some());
        // Once their reply details gave an ML-KEM-1024 key, it's used, and
        // the same fetch secret opens it.
        let blob = encrypt(&a_acc, &mut sess, &first(&a_key, "1024", &a_card, &b_card.inbox_pub), &{
            let mut c = b_card.clone();
            c.inbox_kem = Some(inbox_kem_public(&fetch_of(&b_inbox)));
            c.inbox_kem1024 = Some(inbox_kem1024_public(&fetch_of(&b_inbox)));
            c
        })
        .unwrap();
        assert_eq!(u16::from_le_bytes([blob[32], blob[33]]) as usize, crate::pq::KEM1024_CT);
        assert!(unseal(&b_inbox, &[9; 32], &blob).is_none());
        assert!(unseal(&b_inbox, &fetch_of(&b_inbox), &blob).is_some());
    }

    #[test]
    fn alice_and_bob_talk_through_sealed_sender() {
        let (a_key, a_acc, _a_inbox, a_card) = party("a.onion");
        let (_b_key, mut b_acc, b_inbox, b_card) = party("b.onion");

        // Alice -> Bob (first message carries her signed card).
        let mut a_sess = outbound_session(&a_acc, &b_card, None).unwrap();
        let first = first(&a_key, "hi bob", &a_card, &b_card.inbox_pub);
        let blob = encrypt(&a_acc, &mut a_sess, &first, &b_card).unwrap();
        assert!(!blob.windows(6).any(|w| w == b"hi bob")); // Pillar sees ciphertext only

        // Post-quantum hybrid sealing (the card has an ML-KEM key).
        assert_eq!(u16::from_le_bytes([blob[32], blob[33]]) as usize, crate::pq::KEM_CT);
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
        let (mut b_sess, got) = decrypt(&mut b_acc, None, sender, &msg).unwrap();
        assert_eq!(got.text, "hi bob");
        let a_card_seen = authenticate_first(&got, sender, &b_inbox).expect("sender authenticated");
        // Deniable: Bob alone can produce the same MAC (it isn't a signature).
        let bob_forgery = {
            let secret = StaticSecret::from(b_inbox);
            let shared = secret.diffie_hellman(&PublicKey::from(a_key.verifying_key().to_montgomery().to_bytes()));
            let key = card_mac_key(shared.as_bytes(), &a_key.verifying_key().to_bytes(), &b_card.inbox_pub);
            *blake3::keyed_hash(&key, &cbor(&a_card)).as_bytes()
        };
        assert_eq!(Some(bob_forgery), got.card_mac);

        // Bob replies using the card from Alice's first message.
        let reply = DmPayload { from: [0; 32], name: "Bob".into(), text: "hey alice".into(), minute: 2, card: None, card_mac: None, reply: None, expire_days: None, credits: Vec::new(), purchase: None, grant: None, circle: None, sync: None, delete: None, avatar: None };
        let blob2 = encrypt(&b_acc, &mut b_sess, &reply, &a_card_seen).unwrap();
        // Alice can't unseal with the wrong inbox secret...
        assert!(unseal(&b_inbox, &fetch_of(&b_inbox), &blob2).is_none());
    }

    #[test]
    fn a_card_opens_until_its_fallback_key_is_replaced_twice() {
        let (a_key, a_acc, _, a_card) = party("a.onion");
        let (_, mut b_acc, b_inbox, old_card) = party("b.onion");
        let send = |acc: &Account, card: &ContactCard, text: &str| {
            let mut sess = outbound_session(acc, card, None).unwrap();
            encrypt(acc, &mut sess, &first(&a_key, text, &a_card, &card.inbox_pub), card).unwrap()
        };
        let open = |acc: &mut Account, blob: &[u8]| {
            let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), blob).unwrap();
            decrypt(acc, None, sender, &msg).map(|(_, p)| p.text)
        };
        assert!(!rotate_fallback_if_due(&mut Account::new(), 100, 100 + FALLBACK_ROTATE_DAYS - 1));
        let mut acc = Account::new();
        assert!(rotate_fallback_if_due(&mut acc, 0, 100));
        // Once replaced, the old card still works.
        let blob = send(&a_acc, &old_card, "after one change");
        assert!(rotate_fallback_if_due(&mut b_acc, 100, 100 + FALLBACK_ROTATE_DAYS));
        assert_eq!(open(&mut b_acc, &blob).as_deref(), Some("after one change"));
        // Replaced again: the key that card carries is gone.
        let blob = send(&a_acc, &old_card, "after two changes");
        assert!(rotate_fallback_if_due(&mut b_acc, 140, 140 + FALLBACK_ROTATE_DAYS));
        assert_eq!(open(&mut b_acc, &blob), None);
    }

    #[test]
    fn a_new_card_keeps_the_fallback_key() {
        let mut acc = Account::new();
        let fetch = [3u8; 32];
        let c1 = make_card(&mut acc, [1; 32], None, fetch, "p.onion".into());
        let c2 = make_card(&mut acc, [1; 32], None, fetch, "p.onion".into());
        let c3 = make_card(&mut acc, [1; 32], None, fetch, "p.onion".into());
        assert!(c1.fallback_key.is_some());
        assert_eq!(c1.fallback_key, c2.fallback_key);
        assert_eq!(c1.fallback_key, c3.fallback_key);
        assert!(c1.one_time_keys.is_empty());
    }

    #[test]
    fn a_claimed_one_time_key_starts_a_session_once() {
        let (_, mut b_acc, b_inbox, b_card) = party("b.onion");
        let fetch = fetch_of(&b_inbox);
        let day = today();
        // Bob leaves signed keys in today's bundle, named in his card.
        let made = b_acc.generate_one_time_keys(2);
        let keys: Vec<[u8; 32]> = made.created.iter().map(|k| k.to_bytes()).collect();
        let signer = prekey_signer(&fetch, day);
        let bundle = prekey_bundle_of(&b_card).expect("the card names today's bundle");
        assert_eq!(bundle, signer.verifying_key().to_bytes());
        let entries = prekey_bundle(&signer, &keys);
        let entry = &entries[..PREKEY_ENTRY];
        assert_eq!(check_prekey(&bundle, entry), Some(keys[0]));
        // Another day's bundle, or a changed key, doesn't check.
        assert!(check_prekey(&prekey_signer(&fetch, day + 1).verifying_key().to_bytes(), entry).is_none());
        let mut bad = entry.to_vec();
        bad[0] ^= 1;
        assert!(check_prekey(&bundle, &bad).is_none());

        let (a_key, a_acc, _, a_card) = party("a.onion");
        let mut sess = outbound_session(&a_acc, &b_card, Some(keys[0])).unwrap();
        let blob = encrypt(&a_acc, &mut sess, &first(&a_key, "one-time", &a_card, &b_card.inbox_pub), &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch, &blob).unwrap();
        assert_eq!(decrypt(&mut b_acc, None, sender, &msg).unwrap().1.text, "one-time");
        // The key is gone from Bob's account: it can't start a second session.
        assert!(!b_acc.one_time_keys().values().any(|k| k.to_bytes() == keys[0]));
        assert!(b_acc.one_time_keys().values().any(|k| k.to_bytes() == keys[1]));
        let (c_key, c_acc, _, c_card) = party("c.onion");
        let mut sess = outbound_session(&c_acc, &b_card, Some(keys[0])).unwrap();
        let blob = encrypt(&c_acc, &mut sess, &first(&c_key, "again", &c_card, &b_card.inbox_pub), &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch, &blob).unwrap();
        assert!(decrypt(&mut b_acc, None, sender, &msg).is_none());
    }

    #[test]
    fn a_conversation_runs_under_the_post_quantum_ratchet() {
        use crate::pqratchet::PqRatchet;
        let (a_key, a_acc, a_inbox, a_card) = party("a.onion");
        let (b_key, mut b_acc, b_inbox, b_card) = party("b.onion");
        let (mut a_r, mut b_r) = (PqRatchet::default(), PqRatchet::default());
        let mut a_sess = outbound_session(&a_acc, &b_card, None).unwrap();

        let blob = encrypt_with(&a_acc, &mut a_sess, &mut a_r, &first(&a_key, "hi bob", &a_card, &b_card.inbox_pub), &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
        let (mut b_sess, got) = decrypt_with(&mut b_acc, None, &mut b_r, sender, &msg).unwrap();
        assert_eq!(got.text, "hi bob");
        assert!(b_r.established() && !a_r.established());

        // Bob's reply is wrapped for Alice's ratchet key.
        let blob = encrypt_with(&b_acc, &mut b_sess, &mut b_r, &first(&b_key, "hey alice", &b_card, &a_card.inbox_pub), &a_card).unwrap();
        let (sender, msg) = unseal(&a_inbox, &fetch_of(&a_inbox), &blob).unwrap();
        assert!(msg.pq.as_ref().is_some_and(|h| h.ct.len() == crate::pq::KEM1024_CT), "both current apps: ML-KEM-1024");
        // Olm and the inbox keys alone don't open it: the ratchet key is needed.
        let mut a_copy = Account::from_pickle(a_acc.pickle());
        assert!(decrypt(&mut a_copy, Some(Session::from_pickle(a_sess.pickle())), sender, &msg).is_none());
        let mut a_acc = a_acc;
        let (mut a_sess, got) = decrypt_with(&mut a_acc, Some(a_sess), &mut a_r, sender, &msg).unwrap();
        assert_eq!(got.text, "hey alice");

        // A message that isn't genuine leaves the ratchet where it was.
        let before = cbor(&a_r);
        let (m_key, m_acc, _, m_card) = party("m.onion");
        let mut m_sess = outbound_session(&m_acc, &a_card, None).unwrap();
        let forged = encrypt(&m_acc, &mut m_sess, &first(&m_key, "x", &m_card, &a_card.inbox_pub), &a_card).unwrap();
        let (_, fmsg) = unseal(&a_inbox, &fetch_of(&a_inbox), &forged).unwrap();
        assert!(decrypt_with(&mut a_acc, None, &mut a_r, sender, &fmsg).is_none());
        assert_eq!(before, cbor(&a_r));

        // Both directions keep working, and sizes stay in the same bucket.
        let blob2 = encrypt_with(&a_acc, &mut a_sess, &mut a_r, &first(&a_key, "again", &a_card, &b_card.inbox_pub), &b_card).unwrap();
        assert_eq!(blob2.len(), blob.len());
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob2).unwrap();
        assert_eq!(decrypt_with(&mut b_acc, Some(b_sess), &mut b_r, sender, &msg).unwrap().1.text, "again");
    }

    #[test]
    fn two_senders_with_the_same_card_both_get_through() {
        let (_, mut b_acc, b_inbox, b_card) = party("b.onion");
        for name in ["one", "two", "three"] {
            let (key, acc, _, card) = party("a.onion");
            let mut sess = outbound_session(&acc, &b_card, None).unwrap();
            for n in 0..2 {
                let text = format!("{name} {n}");
                let blob = encrypt(&acc, &mut sess, &first(&key, &text, &card, &b_card.inbox_pub), &b_card).unwrap();
                let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
                assert_eq!(decrypt(&mut b_acc, None, sender, &msg).unwrap().1.text, text);
            }
        }
    }

    #[test]
    fn version_1_sessions_from_older_apps_still_open() {
        let (a_key, a_acc, _, a_card) = party("a.onion");
        let (_, mut b_acc, b_inbox, b_card) = party("b.onion");
        let otk = Curve25519PublicKey::from_bytes(b_card.fallback_key.unwrap());
        let mut old = a_acc.create_outbound_session(SessionConfig::version_1(), Curve25519PublicKey::from_bytes(b_card.olm_identity), otk).unwrap();
        let blob = encrypt(&a_acc, &mut old, &first(&a_key, "from v1", &a_card, &b_card.inbox_pub), &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
        let (sess, got) = decrypt(&mut b_acc, None, sender, &msg).unwrap();
        assert_eq!(got.text, "from v1");
        assert_eq!(sess.session_config(), SessionConfig::version_1());
    }

    #[test]
    fn first_messages_and_replies_are_the_same_size() {
        let (a_key, a_acc, _, a_card) = party("a.onion");
        let (_, mut b_acc, b_inbox, b_card) = party("b.onion");
        let reply_info = |c: &ContactCard| ReplyInfo { pillar: c.pillar.clone(), inbox_pub: c.inbox_pub, inbox_ids: c.inbox_ids.clone(), inbox_kem: c.inbox_kem.clone(), inbox_kem1024: None };
        let mut a_sess = outbound_session(&a_acc, &b_card, None).unwrap();
        let mut f = first(&a_key, "hi bob", &a_card, &b_card.inbox_pub);
        f.reply = Some(reply_info(&a_card));
        let first_blob = encrypt(&a_acc, &mut a_sess, &f, &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &first_blob).unwrap();
        let (mut b_sess, got) = decrypt(&mut b_acc, None, sender, &msg).unwrap();
        assert_eq!(got.text, "hi bob");
        let mut r = f.clone();
        r.card = None;
        r.card_mac = None;
        r.reply = Some(reply_info(&b_card));
        r.text = "a longer reply that goes on for a while".repeat(20);
        let reply_blob = encrypt(&b_acc, &mut b_sess, &r, &a_card).unwrap();
        assert_eq!(first_blob.len(), reply_blob.len());
        assert!(first_blob.len() <= MAX_BLOB);
        // Every bucket is hit exactly, and stays a deposit after sealing.
        for len in (0..2100).chain((24_000..24_600).step_by(37)).chain([30_000, 50_000]) {
            let mut w = Wire { sender_identity: [1; 32], olm_type: 1, olm: vec![7; len], pad: Vec::new(), pq: None };
            pad_wire(&mut w);
            let n = cbor(&w).len();
            assert!(PAD_BUCKETS.contains(&n), "{len} -> {n}");
            assert!(n + 1200 <= MAX_BLOB);
        }
    }

    #[test]
    fn cards_without_an_ml_kem_key_still_work() {
        let (a_key, a_acc, _, a_card) = party("a.onion");
        let (_, mut b_acc, b_inbox, mut b_card) = party("b.onion");
        b_card.inbox_kem = None; // an older app
        let mut sess = outbound_session(&a_acc, &b_card, None).unwrap();
        let blob = encrypt(&a_acc, &mut sess, &first(&a_key, "hi", &a_card, &b_card.inbox_pub), &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
        assert_eq!(decrypt(&mut b_acc, None, sender, &msg).unwrap().1.text, "hi");
    }

    #[test]
    fn forged_first_message_is_rejected() {
        let (a_key, a_acc, _, a_card) = party("a.onion");
        let (_, mut b_acc, b_inbox, b_card) = party("b.onion");
        let (mallory_key, _, _, _) = party("m.onion");
        // Mallory MACs Alice's card with her own key but claims to be Alice.
        let mut sess = outbound_session(&a_acc, &b_card, None).unwrap();
        let mut forged = first(&mallory_key, "send money", &a_card, &b_card.inbox_pub);
        forged.from = a_key.verifying_key().to_bytes();
        let blob = encrypt(&a_acc, &mut sess, &forged, &b_card).unwrap();
        let (sender, msg) = unseal(&b_inbox, &fetch_of(&b_inbox), &blob).unwrap();
        let (_, got) = decrypt(&mut b_acc, None, sender, &msg).unwrap();
        assert!(authenticate_first(&got, sender, &b_inbox).is_none());
    }

    #[test]
    fn shards_and_prefixes() {
        let id = [0xAB, 0xCD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let s = shard_of(&id);
        assert_eq!(s, 0xABCD);
        assert!(prefix_matches(s, 0, 0)); // depth 0: everything
        assert_eq!(prefix_of(s, 4), 0xA);
        assert!(prefix_matches(s, 8, 0xAB) && !prefix_matches(s, 8, 0xAC));
        assert_eq!(deposit_bits(1000), DEPOSIT_POW_BITS);
        assert_eq!(deposit_bits(64 * 1024), DEPOSIT_POW_BITS + 3);
    }

    #[test]
    fn mailbox_padding_is_stable_for_the_day_and_hides_the_count() {
        use std::collections::BTreeSet;
        let secret = [9u8; 32];
        let pad = padding_prefixes(&secret, "p.onion", 100, 4);
        assert!((PAD_MIN..=PAD_MAX).contains(&pad.len()));
        // Two polls on the same day, before and after a real prefix is
        // added: the second is the first plus that one entry, nothing else.
        let real: BTreeSet<u16> = [3u16, 7].into_iter().collect();
        let before = padded_prefixes(&secret, "p.onion", 100, 4, &real);
        let new = (0..16u16).find(|p| !before.contains(p)).unwrap();
        let mut more = real.clone();
        more.insert(new);
        let after = padded_prefixes(&secret, "p.onion", 100, 4, &more);
        let mut want = before.clone();
        want.insert(new);
        assert_eq!(after, want);
        // The padding is the same whatever the real prefixes are.
        assert!(pad.is_subset(&before) && pad.is_subset(&after));
        assert_eq!(padded_prefixes(&secret, "p.onion", 100, 4, &BTreeSet::new()), pad);
        // How much padding varies (it's secret), so the count of a set
        // doesn't give away the number of real prefixes.
        let counts: BTreeSet<usize> = (0..40).map(|d| padding_prefixes(&secret, "p.onion", d, 4).len()).collect();
        assert!(counts.len() > 2, "{counts:?}");
        // Another day, Pillar or reader: other padding.
        assert!((101..110).any(|d| padding_prefixes(&secret, "p.onion", d, 4) != pad));
        assert!((0..8u8).any(|i| padding_prefixes(&[i; 32], "p.onion", 100, 4) != pad));
        assert!(padding_prefixes(&secret, "q.onion", 100, 4) != pad || padding_prefixes(&secret, "r.onion", 100, 4) != pad);
        // Depth 0 is everything; a small space is simply all of it.
        assert!(padding_prefixes(&secret, "p.onion", 100, 0).is_empty());
        assert_eq!(padding_prefixes(&secret, "p.onion", 100, 1).len(), 2);
        assert_eq!(padded_prefixes(&secret, "p.onion", 100, 0, &[0].into_iter().collect()).len(), 1);
    }

    #[test]
    fn inbox_ids_rotate_daily() {
        let k = crate::random_bytes::<32>();
        assert_ne!(inbox_id(&k, 100), inbox_id(&k, 101));
        assert_eq!(inbox_id(&k, 100), inbox_id(&k, 100));
    }
}

#[cfg(test)]
mod inbox_capability_tests {
    use super::*;

    #[test]
    fn only_the_owner_can_derive_the_fetch_token() {
        let secret = crate::random_bytes::<32>();
        let ids = upcoming_inbox_ids(&secret);
        let today_id = deliver_to(&ids).unwrap();
        // The owner's token hashes to the published ID...
        assert_eq!(inbox_id_from_token(&fetch_token(&secret, today())), today_id);
        // ...and knowing the ID (as a contact does) doesn't give the token.
        assert_ne!(inbox_id_from_token(&today_id), today_id);
        assert_eq!(ids.len() as u64, INBOX_DAYS_AHEAD + 2);
    }
}
