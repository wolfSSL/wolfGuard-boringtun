use crate::noise::handshake::{LABEL_COOKIE, LABEL_MAC1};
use crate::noise::suite::{Digest, Suite};
use crate::noise::{HandshakeInit, HandshakeResponse, Packet, Tunn, TunnResult, WireGuardError};

#[cfg(feature = "mock-instant")]
use mock_instant::Instant;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};
use ring::constant_time::verify_slices_are_equal;
use wolfssl_wolfcrypt::aes::GCM;

const COOKIE_REFRESH: u64 = 128; // Use 128 and not 120 so the compiler can optimize out the division
/// The longest cookie any suite here uses, for stack buffers. Used to the
/// suite's own cookie_len().
const MAX_COOKIE_SIZE: usize = 48;
/// The longest cookie reply nonce any suite here uses, XChaCha20's 24.
const MAX_COOKIE_NONCE_SIZE: usize = 24;

/// How often should reset count in seconds
const RESET_PERIOD: u64 = 1;

/// A cookie, which is MAC-sized and so not one length any more: 16 under stock
/// WireGuard, 32 under the deployed suite, 48 under SHA-384.
type Cookie = Digest;

/// There are two places where WireGuard requires "randomness" for cookies
/// * The 16 byte nonce in the cookie massage - here the only goal is to avoid nonce reuse
/// * A secret value that changes every two minutes
/// Because the main goal of the cookie is simply for a party to prove ownership of an IP address
/// we can relax the randomness definition a bit, in order to avoid locking, because using less
/// resources is the main goal of any DoS prevention mechanism.
/// In order to avoid locking and calls to rand we derive pseudo random values using the AEAD and
/// some counters.
pub struct RateLimiter {
    /// The key we use to derive the nonce
    nonce_key: [u8; 32],
    /// The key we use to derive the cookie
    secret_key: [u8; 32],
    start_time: Instant,
    /// A single 64 bit counter (should suffice for many years)
    nonce_ctr: AtomicU64,
    /// This device's own public key.
    ///
    /// The mac1 and cookie keys are `hash(label || public_key)` under each
    /// suite's hash, so they follow from a suite and this key. They are derived
    /// per suite on demand (see `mac1_key_for`/`cookie_key_for`) rather than from a fixed
    /// suite list, so the device serves any composed suite, not a curated set.
    public_key: Box<[u8]>,
    limit: u64,
    /// The counter since last reset
    count: AtomicU64,
    /// The time last reset was performed on this rate limiter
    last_reset: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(public_key: &[u8], limit: u64) -> Self {
        let mut secret_key = [0u8; 32];
        OsRng.fill_bytes(&mut secret_key);
        RateLimiter {
            nonce_key: Self::rand_bytes(),
            secret_key,
            start_time: Instant::now(),
            nonce_ctr: AtomicU64::new(0),
            public_key: public_key.into(),
            limit,
            count: AtomicU64::new(0),
            last_reset: Mutex::new(Instant::now()),
        }
    }

    fn rand_bytes() -> [u8; 32] {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    }

    /// Reset packet count (ideally should be called with a period of 1 second)
    pub fn reset_count(&self) {
        // The rate limiter is not very accurate, but at the scale we care about it doesn't matter much
        let current_time = Instant::now();
        let mut last_reset_time = self.last_reset.lock();
        if current_time.duration_since(*last_reset_time).as_secs() >= RESET_PERIOD {
            self.count.store(0, Ordering::SeqCst);
            *last_reset_time = current_time;
        }
    }

    /// Compute the correct cookie value based on the current secret value and the source IP
    ///
    /// Through the SUITE's MAC, which is what makes the result the suite's
    /// cookie length without truncating or stretching anything. It used to be
    /// a hardcoded HMAC-SHA256, on the stated grounds that this secret is
    /// never derived by a peer and so has no interoperability requirement.
    /// That reasoning is still true of the ALGORITHM and was never true of the
    /// length: a 32 byte output cannot fill SHA-384's 48 byte cookie at all,
    /// and it is the one place the three implementations can simply agree.
    fn current_cookie(&self, suite: &Suite, addr: IpAddr) -> Cookie {
        let mut addr_bytes = [0u8; 16];

        match addr {
            IpAddr::V4(a) => addr_bytes[..4].copy_from_slice(&a.octets()[..]),
            IpAddr::V6(a) => addr_bytes[..].copy_from_slice(&a.octets()[..]),
        }

        // The current cookie for a given IP is the MAC(responder.changing_secret_every_two_minutes, initiator.ip_address)
        // First we derive the secret from the current time, the value of cur_counter would change with time.
        let cur_counter = Instant::now().duration_since(self.start_time).as_secs() / COOKIE_REFRESH;

        // Next we derive the cookie
        suite.mac2(&self.secret_key, &cur_counter.to_le_bytes(), &addr_bytes)
    }

    /// A nonce for one cookie reply, of the suite's cookie nonce length.
    ///
    /// Still a COUNTER through a keyed hash rather than random bytes, which is
    /// the existing design and the stronger one: the key is derived from the
    /// device's static public key and is therefore the same for every reply it
    /// ever sends, so a repeated nonce is a real failure rather than a remote
    /// one. The counter gives none, where random bytes give a birthday bound.
    ///
    /// Taken from the KDF hash rather than the MAC, because the output has to
    /// cover 24 bytes for stock WireGuard and the MAC is only 16 there.
    fn nonce(&self, suite: &Suite, out: &mut [u8]) {
        let ctr = self.nonce_ctr.fetch_add(1, Ordering::Relaxed);
        let wide = suite.hmac(&self.nonce_key, &ctr.to_le_bytes());
        out.copy_from_slice(&wide[..out.len()]);
    }

    fn is_under_load(&self) -> bool {
        self.count.fetch_add(1, Ordering::SeqCst) >= self.limit
    }

    /// The mac1 key for a suite, derived on demand.
    ///
    /// `hash(LABEL_MAC1 || our public key)` under the suite's hash, so it
    /// follows from the suite and this device's public key with nothing to keep
    /// in a table. Deriving it here is what lets the device serve any composed
    /// suite rather than a fixed set; this one fixed-size hash is dwarfed by the
    /// mac1 computation over the whole message on the same path. The cookie key
    /// is separate (`cookie_key_for`) so the pre-auth mac1 check does not derive
    /// a key it never uses.
    fn mac1_key_for(&self, suite: &Suite) -> Digest {
        suite.hash(LABEL_MAC1, &self.public_key)
    }

    /// The cookie key for a suite, derived on demand; see [`mac1_key_for`].
    ///
    /// [`mac1_key_for`]: Self::mac1_key_for
    fn cookie_key_for(&self, suite: &Suite) -> Digest {
        suite.hash(LABEL_COOKIE, &self.public_key)
    }

    pub(crate) fn format_cookie_reply<'a>(
        &self,
        suite: &Suite,
        idx: u32,
        cookie: Cookie,
        mac1: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if dst.len() < suite.cookie_reply_len() {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (nonce, rest) = rest.split_at_mut(suite.cookie_nonce_len);
        let (encrypted_cookie, _) =
            rest.split_at_mut(suite.cookie_len() + suite.aead_overhead);

        // msg.message_type = 3
        // msg.reserved_zero = { 0, 0, 0 }
        message_type.copy_from_slice(&super::COOKIE_REPLY.to_le_bytes());
        // msg.receiver_index = little_endian(initiator.sender_index)
        receiver_index.copy_from_slice(&idx.to_le_bytes());
        self.nonce(suite, nonce);

        /* Through the suite's COOKIE aead, which for stock WireGuard is
         * XChaCha20-Poly1305 where its handshake aead is ChaCha20. This sealed
         * with AES-GCM whatever the suite was. */
        suite.seal_cookie(
            encrypted_cookie,
            suite.cookie_key(&self.cookie_key_for(suite))?,
            nonce,
            &cookie,
            mac1,
        )?;

        Ok(&mut dst[..suite.cookie_reply_len()])
    }

    /// Verify the MAC fields on the datagram, and apply rate limiting if needed
    pub fn verify_packet<'a, 'b>(
        &self,
        src_addr: Option<IpAddr>,
        src: &'a [u8],
        dst: &'b mut [u8],
        response_suite: Option<&'static Suite>,
    ) -> Result<Packet<'a>, TunnResult<'b>> {
        let packet = Tunn::parse_incoming_packet(src, response_suite)?;

        /* The MAC geometry is measured over the message the suite framed, not
         * over the datagram: a named initiation carries its name after the
         * MACs, so measuring from the datagram's end would put mac1 inside the
         * name. A response carries no name, so the two are equal there. */
        let framed = match &packet {
            Packet::HandshakeInit(p) => Some((p.sender_idx, p.suite, p.framed_len)),
            Packet::HandshakeResponse(p) => Some((p.sender_idx, p.suite, src.len())),
            _ => None,
        };
        if let Some((sender_idx, suite, framed_len)) = framed {
            let src = &src[..framed_len];
            /* The MAC fields are located from the suite, not by subtracting two
             * hardcoded widths from the end of the packet. Those constants are
             * right only for the suite they were written for, and they are
             * wrong in the same way in the writer, so the two agree with each
             * other while mac1 straddles the mac1/mac2 boundary. */
            let mac1_key = self.mac1_key_for(suite);
            let (msg, macs) = src.split_at(suite.mac1_offset(src.len()));
            /* Split at the MAC width, not the hash width. Those are equal in
             * every suite shipped so far and differ in stock WireGuard, where
             * the hash is 32 and each MAC field is 16: splitting at the hash
             * made mac1 span both fields and nothing verified. */
            let (mac1, mac2) = macs.split_at(suite.mac_len);

            let computed_mac1 = suite.mac(&mac1_key, msg);
            verify_slices_are_equal(&computed_mac1, mac1)
                .map_err(|_| TunnResult::Err(WireGuardError::InvalidMac))?;

            if self.is_under_load() {
                let addr = match src_addr {
                    None => return Err(TunnResult::Err(WireGuardError::UnderLoad)),
                    Some(addr) => addr,
                };

                // Only given an address can we validate mac2
                let cookie = self.current_cookie(suite, addr);
                let computed_mac2 = suite.mac2(&cookie, msg, mac1);

                if verify_slices_are_equal(&computed_mac2, mac2).is_err() {
                    let cookie_packet = self
                        .format_cookie_reply(suite, sender_idx, cookie, mac1, dst)
                        .map_err(TunnResult::Err)?;
                    return Err(TunnResult::WriteToNetwork(cookie_packet));
                }
            }
        }

        Ok(packet)
    }
}
