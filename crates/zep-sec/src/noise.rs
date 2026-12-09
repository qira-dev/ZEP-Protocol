#![forbid(unsafe_code)]

use crate::SecError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};
use zep_wire::{flags, FrameHeader, Lane, Opcode};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Fills `dst` with cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(dst: &mut [u8]) {
    getrandom::fill(dst).expect("OS CSPRNG unavailable");
}

/// Returns a cryptographically secure random `u64` from the OS CSPRNG.
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    random_bytes(&mut b);
    u64::from_le_bytes(b)
}

pub const AEAD_TAG_LEN: usize = 16;
pub const DH_LEN: usize = 32;
pub const DEFAULT_REKEY_FRAMES: u64 = 1 << 20; // 1,048,576 frames
pub const DEFAULT_REKEY_SECS: u64 = 3600; // 1 hour

const NOISE_IK_PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE3";
const NOISE_XX_PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_ChaChaPoly_BLAKE3";
const REKEY_MAX_NONCE: [u8; 12] = [0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// X25519 static keypair for Noise handshakes. Secret bytes are zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StaticKeypair {
    secret: [u8; 32],
    #[zeroize(skip)]
    public: [u8; 32],
}

impl StaticKeypair {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *seed);
        let sk = StaticSecret::from(*seed);
        let pk = PublicKey::from(&sk);
        Self {
            secret: sk.to_bytes(),
            public: pk.to_bytes(),
        }
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let sk = StaticSecret::from(secret);
        let pk = PublicKey::from(&sk);
        Self {
            secret: sk.to_bytes(),
            public: pk.to_bytes(),
        }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    fn dh(&self, remote_public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, SecError> {
        let sk = StaticSecret::from(self.secret);
        let pk = PublicKey::from(*remote_public);
        let shared = Zeroizing::new(sk.diffie_hellman(&pk).to_bytes());
        // Reject low-order / all-zero points in constant time
        if shared.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return Err(SecError::InvalidDhKey);
        }
        Ok(shared)
    }
}

impl std::fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoisePattern {
    /// Known responder static public key (1-RTT, 2 messages).
    IK,
    /// First-contact mutual authentication (1.5-RTT, 3 messages).
    XX,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseRole {
    Initiator,
    Responder,
}

/// Noise CipherState using ChaCha20-Poly1305.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct CipherState {
    key: [u8; 32],
    has_key: bool,
    nonce: u64,
}

impl CipherState {
    fn empty() -> Self {
        Self {
            key: [0u8; 32],
            has_key: false,
            nonce: 0,
        }
    }

    fn initialize_key(&mut self, key: [u8; 32]) {
        self.key = key;
        self.has_key = true;
        self.nonce = 0;
    }

    fn noise_nonce(n: u64) -> Nonce {
        let mut raw = [0u8; 12];
        raw[4..12].copy_from_slice(&n.to_le_bytes());
        *Nonce::from_slice(&raw)
    }

    fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SecError> {
        if !self.has_key {
            return Ok(plaintext.to_vec());
        }
        if self.nonce == u64::MAX {
            return Err(SecError::AeadFailed);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Self::noise_nonce(self.nonce);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .map_err(|_| SecError::AeadFailed)?;
        self.nonce += 1;
        Ok(ct)
    }

    fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, SecError> {
        if !self.has_key {
            return Ok(ciphertext.to_vec());
        }
        if self.nonce == u64::MAX {
            return Err(SecError::AeadFailed);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Self::noise_nonce(self.nonce);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .map_err(|_| SecError::AeadFailed)?;
        self.nonce += 1;
        Ok(pt)
    }

    /// Standard Noise REKEY(k) = ENCRYPT(k, maxnonce, zerolen, zeros_32)[..32].
    fn rekey(&mut self) -> Result<(), SecError> {
        if !self.has_key {
            return Err(SecError::AeadFailed);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Nonce::from_slice(&REKEY_MAX_NONCE);
        let zeros = [0u8; 32];
        let out = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &zeros,
                    aad: &[],
                },
            )
            .map_err(|_| SecError::AeadFailed)?;
        self.key.copy_from_slice(&out[..32]);
        Ok(())
    }

    /// Encrypts with an explicit 96-bit nonce (`[epoch_le(4B) || seq_le(8B)]`) and associated data.
    /// Rejects `REKEY_MAX_NONCE` so transport frames can never collide with Noise `REKEY(k)`.
    fn encrypt_explicit_nonce(
        &self,
        nonce_bytes: &[u8; 12],
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SecError> {
        if !self.has_key {
            return Err(SecError::AeadFailed);
        }
        if nonce_bytes == &REKEY_MAX_NONCE {
            return Err(SecError::InvalidFrameMeta("reserved rekey nonce forbidden"));
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .map_err(|_| SecError::AeadFailed)
    }

    /// Decrypts with an explicit 96-bit nonce (`[epoch_le(4B) || seq_le(8B)]`) and associated data.
    /// Rejects `REKEY_MAX_NONCE` so transport frames can never collide with Noise `REKEY(k)`.
    fn decrypt_explicit_nonce(
        &self,
        nonce_bytes: &[u8; 12],
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SecError> {
        if !self.has_key {
            return Err(SecError::AeadFailed);
        }
        if nonce_bytes == &REKEY_MAX_NONCE {
            return Err(SecError::InvalidFrameMeta("reserved rekey nonce forbidden"));
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .map_err(|_| SecError::AeadFailed)
    }
}

/// Noise SymmetricState using BLAKE3 hash & HKDF.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SymmetricState {
    cipher: CipherState,
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn initialize(protocol_name: &[u8]) -> Self {
        let mut h = [0u8; 32];
        if protocol_name.len() <= 32 {
            h[..protocol_name.len()].copy_from_slice(protocol_name);
        } else {
            h = *blake3::hash(protocol_name).as_bytes();
        }
        Self {
            cipher: CipherState::empty(),
            ck: h,
            h,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.h);
        hasher.update(data);
        self.h = *hasher.finalize().as_bytes();
    }

    fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let temp_key = Zeroizing::new(*blake3::keyed_hash(chaining_key, ikm).as_bytes());
        let out1 = Zeroizing::new(*blake3::keyed_hash(&temp_key, &[0x01]).as_bytes());
        let mut buf2 = Zeroizing::new([0u8; 33]);
        buf2[..32].copy_from_slice(&*out1);
        buf2[32] = 0x02;
        let out2 = Zeroizing::new(*blake3::keyed_hash(&temp_key, &*buf2).as_bytes());
        (out1, out2)
    }

    fn hkdf3(chaining_key: &[u8; 32], ikm: &[u8]) -> [Zeroizing<[u8; 32]>; 3] {
        let temp_key = Zeroizing::new(*blake3::keyed_hash(chaining_key, ikm).as_bytes());
        let out1 = Zeroizing::new(*blake3::keyed_hash(&temp_key, &[0x01]).as_bytes());
        let mut buf2 = Zeroizing::new([0u8; 33]);
        buf2[..32].copy_from_slice(&*out1);
        buf2[32] = 0x02;
        let out2 = Zeroizing::new(*blake3::keyed_hash(&temp_key, &*buf2).as_bytes());
        let mut buf3 = Zeroizing::new([0u8; 33]);
        buf3[..32].copy_from_slice(&*out2);
        buf3[32] = 0x03;
        let out3 = Zeroizing::new(*blake3::keyed_hash(&temp_key, &*buf3).as_bytes());
        [out1, out2, out3]
    }

    fn mix_key(&mut self, ikm: impl AsRef<[u8]>) {
        let (ck, temp_k) = Self::hkdf2(&self.ck, ikm.as_ref());
        self.ck = *ck;
        self.cipher.initialize_key(*temp_k);
    }

    /// Noise §9.2 `MixKeyAndHash(ikm)`: derives `(ck, temp_h, temp_k)` via 3-output HKDF,
    /// mixes `temp_h` (never raw `ikm`) into the transcript hash, and initializes the cipher key.
    fn mix_key_and_hash(&mut self, ikm: impl AsRef<[u8]>) {
        let [ck, temp_h, temp_k] = Self::hkdf3(&self.ck, ikm.as_ref());
        self.ck = *ck;
        self.mix_hash(&*temp_h);
        self.cipher.initialize_key(*temp_k);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SecError> {
        let ct = self.cipher.encrypt_with_ad(&self.h, plaintext)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, SecError> {
        let pt = self.cipher.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = Self::hkdf2(&self.ck, &[]);
        let mut c1 = CipherState::empty();
        let mut c2 = CipherState::empty();
        c1.initialize_key(*k1);
        c2.initialize_key(*k2);
        (c1, c2)
    }
}

/// Stateful Noise handshake driver supporting `Noise_IK` and `Noise_XX`.
pub struct NoiseHandshake {
    pattern: NoisePattern,
    role: NoiseRole,
    step: u8,
    symmetric: SymmetricState,
    local_static: StaticKeypair,
    local_ephemeral: Option<StaticKeypair>,
    remote_static: Option<[u8; 32]>,
    remote_ephemeral: Option<[u8; 32]>,
}

impl NoiseHandshake {
    /// Starts a `Noise_IK` initiator handshake knowing the responder's static X25519 public key.
    pub fn new_ik_initiator(
        local_static: StaticKeypair,
        remote_static_pub: [u8; 32],
        prologue: &[u8],
    ) -> Self {
        let mut sym = SymmetricState::initialize(NOISE_IK_PROTOCOL_NAME);
        sym.mix_hash(prologue);
        sym.mix_hash(&remote_static_pub); // Pre-message: <- s
        Self {
            pattern: NoisePattern::IK,
            role: NoiseRole::Initiator,
            step: 0,
            symmetric: sym,
            local_static,
            local_ephemeral: None,
            remote_static: Some(remote_static_pub),
            remote_ephemeral: None,
        }
    }

    /// Starts a `Noise_IK` responder handshake.
    pub fn new_ik_responder(local_static: StaticKeypair, prologue: &[u8]) -> Self {
        let mut sym = SymmetricState::initialize(NOISE_IK_PROTOCOL_NAME);
        sym.mix_hash(prologue);
        sym.mix_hash(&local_static.public_bytes()); // Pre-message: <- s
        Self {
            pattern: NoisePattern::IK,
            role: NoiseRole::Responder,
            step: 0,
            symmetric: sym,
            local_static,
            local_ephemeral: None,
            remote_static: None,
            remote_ephemeral: None,
        }
    }

    /// Starts a post-quantum hybrid `Noise_IK` initiator handshake combining classical X25519
    /// with a caller-supplied 32-byte post-quantum KEM shared secret (e.g., ML-KEM-768) mixed
    /// via Noise §9.2 `MixKeyAndHash` (`HybridX25519MlKem768ChaChaPolyBlake3`).
    /// Rejects all-zero `pq_shared_secret` with `SecError::InvalidDhKey`.
    pub fn new_hybrid_ik_initiator(
        local_static: StaticKeypair,
        remote_static_pub: [u8; 32],
        pq_shared_secret: &[u8; 32],
        prologue: &[u8],
    ) -> Result<Self, SecError> {
        if pq_shared_secret.iter().all(|&b| b == 0) {
            return Err(SecError::InvalidDhKey);
        }
        let mut sym = SymmetricState::initialize(b"Noise_IKpsk0_25519+MLKEM768_ChaChaPoly_BLAKE3");
        sym.mix_hash(prologue);
        sym.mix_hash(&[zep_wire::CipherSuite::HybridX25519MlKem768ChaChaPolyBlake3 as u8]);
        sym.mix_key_and_hash(pq_shared_secret);
        sym.mix_hash(&remote_static_pub); // Pre-message: <- s
        Ok(Self {
            pattern: NoisePattern::IK,
            role: NoiseRole::Initiator,
            step: 0,
            symmetric: sym,
            local_static,
            local_ephemeral: None,
            remote_static: Some(remote_static_pub),
            remote_ephemeral: None,
        })
    }

    /// Starts a post-quantum hybrid `Noise_IK` responder handshake combining classical X25519
    /// with a caller-supplied 32-byte post-quantum KEM shared secret (e.g., ML-KEM-768) mixed
    /// via Noise §9.2 `MixKeyAndHash`. Rejects all-zero `pq_shared_secret`.
    pub fn new_hybrid_ik_responder(
        local_static: StaticKeypair,
        pq_shared_secret: &[u8; 32],
        prologue: &[u8],
    ) -> Result<Self, SecError> {
        if pq_shared_secret.iter().all(|&b| b == 0) {
            return Err(SecError::InvalidDhKey);
        }
        let mut sym = SymmetricState::initialize(b"Noise_IKpsk0_25519+MLKEM768_ChaChaPoly_BLAKE3");
        sym.mix_hash(prologue);
        sym.mix_hash(&[zep_wire::CipherSuite::HybridX25519MlKem768ChaChaPolyBlake3 as u8]);
        sym.mix_key_and_hash(pq_shared_secret);
        sym.mix_hash(&local_static.public_bytes()); // Pre-message: <- s
        Ok(Self {
            pattern: NoisePattern::IK,
            role: NoiseRole::Responder,
            step: 0,
            symmetric: sym,
            local_static,
            local_ephemeral: None,
            remote_static: None,
            remote_ephemeral: None,
        })
    }

    /// Starts a `Noise_XX` initiator handshake (first-contact mutual auth).
    pub fn new_xx_initiator(local_static: StaticKeypair, prologue: &[u8]) -> Self {
        let mut sym = SymmetricState::initialize(NOISE_XX_PROTOCOL_NAME);
        sym.mix_hash(prologue);
        Self {
            pattern: NoisePattern::XX,
            role: NoiseRole::Initiator,
            step: 0,
            symmetric: sym,
            local_static,
            local_ephemeral: None,
            remote_static: None,
            remote_ephemeral: None,
        }
    }

    /// Starts a `Noise_XX` responder handshake (first-contact mutual auth).
    pub fn new_xx_responder(local_static: StaticKeypair, prologue: &[u8]) -> Self {
        let mut sym = SymmetricState::initialize(NOISE_XX_PROTOCOL_NAME);
        sym.mix_hash(prologue);
        Self {
            pattern: NoisePattern::XX,
            role: NoiseRole::Responder,
            step: 0,
            symmetric: sym,
            local_static,
            local_ephemeral: None,
            remote_static: None,
            remote_ephemeral: None,
        }
    }

    pub fn is_finished(&self) -> bool {
        match self.pattern {
            NoisePattern::IK => self.step == 2,
            NoisePattern::XX => self.step == 3,
        }
    }

    pub fn remote_static_public(&self) -> Option<[u8; 32]> {
        self.remote_static
    }

    /// Produces the next outbound handshake message, optionally carrying a handshake payload.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, SecError> {
        let mut out = Vec::with_capacity(96 + payload.len() + AEAD_TAG_LEN);
        match (self.pattern, self.role, self.step) {
            // Noise_IK Msg 1 (I -> R): e, es, s, ss
            (NoisePattern::IK, NoiseRole::Initiator, 0) => {
                let rs = self
                    .remote_static
                    .ok_or(SecError::HandshakeState("missing responder static key"))?;
                let e = StaticKeypair::generate();
                let e_pub = e.public_bytes();
                out.extend_from_slice(&e_pub);
                self.symmetric.mix_hash(&e_pub);

                let es = e.dh(&rs)?;
                self.symmetric.mix_key(&es);

                let enc_s = self
                    .symmetric
                    .encrypt_and_hash(&self.local_static.public_bytes())?;
                out.extend_from_slice(&enc_s);

                let ss = self.local_static.dh(&rs)?;
                self.symmetric.mix_key(&ss);

                let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
                out.extend_from_slice(&enc_payload);

                self.local_ephemeral = Some(e);
                self.step = 1;
                Ok(out)
            }
            // Noise_IK Msg 2 (R -> I): e, ee, se
            (NoisePattern::IK, NoiseRole::Responder, 1) => {
                let re = self
                    .remote_ephemeral
                    .ok_or(SecError::HandshakeState("missing initiator ephemeral key"))?;
                let rs = self
                    .remote_static
                    .ok_or(SecError::HandshakeState("missing initiator static key"))?;
                let e = StaticKeypair::generate();
                let e_pub = e.public_bytes();
                out.extend_from_slice(&e_pub);
                self.symmetric.mix_hash(&e_pub);

                let ee = e.dh(&re)?;
                self.symmetric.mix_key(&ee);

                let se = e.dh(&rs)?;
                self.symmetric.mix_key(&se);

                let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
                out.extend_from_slice(&enc_payload);

                self.local_ephemeral = Some(e);
                self.step = 2;
                Ok(out)
            }
            // Noise_XX Msg 1 (I -> R): e
            (NoisePattern::XX, NoiseRole::Initiator, 0) => {
                let e = StaticKeypair::generate();
                let e_pub = e.public_bytes();
                out.extend_from_slice(&e_pub);
                self.symmetric.mix_hash(&e_pub);

                let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
                out.extend_from_slice(&enc_payload);

                self.local_ephemeral = Some(e);
                self.step = 1;
                Ok(out)
            }
            // Noise_XX Msg 2 (R -> I): e, ee, s, es
            (NoisePattern::XX, NoiseRole::Responder, 1) => {
                let re = self
                    .remote_ephemeral
                    .ok_or(SecError::HandshakeState("missing initiator ephemeral key"))?;
                let e = StaticKeypair::generate();
                let e_pub = e.public_bytes();
                out.extend_from_slice(&e_pub);
                self.symmetric.mix_hash(&e_pub);

                let ee = e.dh(&re)?;
                self.symmetric.mix_key(&ee);

                let enc_s = self
                    .symmetric
                    .encrypt_and_hash(&self.local_static.public_bytes())?;
                out.extend_from_slice(&enc_s);

                let es = self.local_static.dh(&re)?;
                self.symmetric.mix_key(&es);

                let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
                out.extend_from_slice(&enc_payload);

                self.local_ephemeral = Some(e);
                self.step = 2;
                Ok(out)
            }
            // Noise_XX Msg 3 (I -> R): s, se
            (NoisePattern::XX, NoiseRole::Initiator, 2) => {
                let re = self
                    .remote_ephemeral
                    .ok_or(SecError::HandshakeState("missing responder ephemeral key"))?;
                let enc_s = self
                    .symmetric
                    .encrypt_and_hash(&self.local_static.public_bytes())?;
                out.extend_from_slice(&enc_s);

                let se = self.local_static.dh(&re)?;
                self.symmetric.mix_key(&se);

                let enc_payload = self.symmetric.encrypt_and_hash(payload)?;
                out.extend_from_slice(&enc_payload);

                self.step = 3;
                Ok(out)
            }
            _ => Err(SecError::HandshakeState(
                "write_message called in invalid step",
            )),
        }
    }

    /// Processes an inbound handshake message and returns its decrypted payload.
    /// On failure, `SymmetricState` is rolled back atomically so state is never corrupted.
    pub fn read_message(&mut self, msg: &[u8]) -> Result<Vec<u8>, SecError> {
        let saved = self.symmetric.clone();
        match self.read_message_inner(msg) {
            Ok(pt) => Ok(pt),
            Err(e) => {
                self.symmetric = saved;
                Err(e)
            }
        }
    }

    fn read_message_inner(&mut self, msg: &[u8]) -> Result<Vec<u8>, SecError> {
        match (self.pattern, self.role, self.step) {
            // Noise_IK Msg 1 (R reads): e(32), es, s(32+16), ss, payload
            (NoisePattern::IK, NoiseRole::Responder, 0) => {
                if msg.len() < DH_LEN + (DH_LEN + AEAD_TAG_LEN) + AEAD_TAG_LEN {
                    return Err(SecError::HandshakeState("Noise_IK msg1 too short"));
                }
                let mut re = [0u8; 32];
                re.copy_from_slice(&msg[..32]);
                self.symmetric.mix_hash(&re);

                let es = self.local_static.dh(&re)?;
                self.symmetric.mix_key(&es);

                let rs_bytes = self
                    .symmetric
                    .decrypt_and_hash(&msg[32..32 + DH_LEN + AEAD_TAG_LEN])?;
                if rs_bytes.len() != 32 {
                    return Err(SecError::HandshakeState("invalid initiator static key len"));
                }
                let mut rs = [0u8; 32];
                rs.copy_from_slice(&rs_bytes);

                let ss = self.local_static.dh(&rs)?;
                self.symmetric.mix_key(&ss);

                let payload = self
                    .symmetric
                    .decrypt_and_hash(&msg[32 + DH_LEN + AEAD_TAG_LEN..])?;

                self.remote_ephemeral = Some(re);
                self.remote_static = Some(rs);
                self.step = 1;
                Ok(payload)
            }
            // Noise_IK Msg 2 (I reads): e(32), ee, se, payload
            (NoisePattern::IK, NoiseRole::Initiator, 1) => {
                if msg.len() < DH_LEN + AEAD_TAG_LEN {
                    return Err(SecError::HandshakeState("Noise_IK msg2 too short"));
                }
                let e_local = self
                    .local_ephemeral
                    .as_ref()
                    .ok_or(SecError::HandshakeState("missing local ephemeral key"))?;
                let mut re = [0u8; 32];
                re.copy_from_slice(&msg[..32]);
                self.symmetric.mix_hash(&re);

                let ee = e_local.dh(&re)?;
                self.symmetric.mix_key(&ee);

                let se = self.local_static.dh(&re)?;
                self.symmetric.mix_key(&se);

                let payload = self.symmetric.decrypt_and_hash(&msg[32..])?;

                self.remote_ephemeral = Some(re);
                self.step = 2;
                Ok(payload)
            }
            // Noise_XX Msg 1 (R reads): e(32), payload
            (NoisePattern::XX, NoiseRole::Responder, 0) => {
                if msg.len() < DH_LEN {
                    return Err(SecError::HandshakeState("Noise_XX msg1 too short"));
                }
                let mut re = [0u8; 32];
                re.copy_from_slice(&msg[..32]);
                self.symmetric.mix_hash(&re);

                let payload = self.symmetric.decrypt_and_hash(&msg[32..])?;
                self.remote_ephemeral = Some(re);
                self.step = 1;
                Ok(payload)
            }
            // Noise_XX Msg 2 (I reads): e(32), ee, s(32+16), es, payload
            (NoisePattern::XX, NoiseRole::Initiator, 1) => {
                if msg.len() < DH_LEN + (DH_LEN + AEAD_TAG_LEN) + AEAD_TAG_LEN {
                    return Err(SecError::HandshakeState("Noise_XX msg2 too short"));
                }
                let e_local = self
                    .local_ephemeral
                    .as_ref()
                    .ok_or(SecError::HandshakeState("missing local ephemeral key"))?;
                let mut re = [0u8; 32];
                re.copy_from_slice(&msg[..32]);
                self.symmetric.mix_hash(&re);

                let ee = e_local.dh(&re)?;
                self.symmetric.mix_key(&ee);

                let rs_bytes = self
                    .symmetric
                    .decrypt_and_hash(&msg[32..32 + DH_LEN + AEAD_TAG_LEN])?;
                if rs_bytes.len() != 32 {
                    return Err(SecError::HandshakeState("invalid responder static key len"));
                }
                let mut rs = [0u8; 32];
                rs.copy_from_slice(&rs_bytes);

                let es = e_local.dh(&rs)?;
                self.symmetric.mix_key(&es);

                let payload = self
                    .symmetric
                    .decrypt_and_hash(&msg[32 + DH_LEN + AEAD_TAG_LEN..])?;

                self.remote_ephemeral = Some(re);
                self.remote_static = Some(rs);
                self.step = 2;
                Ok(payload)
            }
            // Noise_XX Msg 3 (R reads): s(32+16), se, payload
            (NoisePattern::XX, NoiseRole::Responder, 2) => {
                if msg.len() < (DH_LEN + AEAD_TAG_LEN) + AEAD_TAG_LEN {
                    return Err(SecError::HandshakeState("Noise_XX msg3 too short"));
                }
                let e_local = self
                    .local_ephemeral
                    .as_ref()
                    .ok_or(SecError::HandshakeState("missing local ephemeral key"))?;
                let rs_bytes = self
                    .symmetric
                    .decrypt_and_hash(&msg[..DH_LEN + AEAD_TAG_LEN])?;
                if rs_bytes.len() != 32 {
                    return Err(SecError::HandshakeState("invalid initiator static key len"));
                }
                let mut rs = [0u8; 32];
                rs.copy_from_slice(&rs_bytes);

                let se = e_local.dh(&rs)?;
                self.symmetric.mix_key(&se);

                let payload = self
                    .symmetric
                    .decrypt_and_hash(&msg[DH_LEN + AEAD_TAG_LEN..])?;

                self.remote_static = Some(rs);
                self.step = 3;
                Ok(payload)
            }
            _ => Err(SecError::HandshakeState(
                "read_message called in invalid step",
            )),
        }
    }

    /// Splits a finished handshake into an authenticated `NoiseSession` transport cipher.
    pub fn into_transport(self) -> Result<NoiseSession, SecError> {
        if !self.is_finished() {
            return Err(SecError::HandshakeState("handshake not finished"));
        }
        let (c1, c2) = self.symmetric.split();
        let (tx, rx) = match self.role {
            NoiseRole::Initiator => (c1, c2),
            NoiseRole::Responder => (c2, c1),
        };
        Ok(NoiseSession {
            tx,
            rx,
            handshake_hash: self.symmetric.h,
            remote_static: self.remote_static,
            tx_frames_since_rekey: 0,
            rx_frames_since_rekey: 0,
            rekey_frame_limit: DEFAULT_REKEY_FRAMES,
            rekey_interval: Duration::from_secs(DEFAULT_REKEY_SECS),
            last_rekey_at: Instant::now(),
            last_sent: None,
            last_recv: None,
            rekey_count: 0,
        })
    }
}

/// Post-handshake E2EE transport session for ZEP frames.
///
/// Security properties:
/// - Nonce is strictly bound to `(epoch: u32, seq: u64)` -> 96-bit ChaCha20-Poly1305 nonce.
/// - Associated Data (AD) is the canonical 28-byte wire header prefix (`header.ad_bytes()`).
/// - Strictly monotonic `(epoch, seq)` enforcement on BOTH outbound (nonce-reuse prevention)
///   and inbound (replay & stale-epoch rejection) frames.
/// - Deterministic automatic rekeying every `rekey_frame_limit` frames (default `2^20`).
pub struct NoiseSession {
    tx: CipherState,
    rx: CipherState,
    handshake_hash: [u8; 32],
    remote_static: Option<[u8; 32]>,
    tx_frames_since_rekey: u64,
    rx_frames_since_rekey: u64,
    rekey_frame_limit: u64,
    rekey_interval: Duration,
    last_rekey_at: Instant,
    last_sent: Option<(u32, u64)>,
    last_recv: Option<(u32, u64)>,
    rekey_count: u64,
}

impl Drop for NoiseSession {
    fn drop(&mut self) {
        self.handshake_hash.zeroize();
    }
}

impl NoiseSession {
    /// Overrides the automatic frame-count rekey limit (useful for testing).
    pub fn with_rekey_frame_limit(mut self, limit: u64) -> Self {
        self.rekey_frame_limit = limit.max(1);
        self
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.handshake_hash
    }

    pub fn remote_static_public(&self) -> Option<[u8; 32]> {
        self.remote_static
    }

    pub fn rekey_count(&self) -> u64 {
        self.rekey_count
    }

    pub fn is_time_rekey_due(&self) -> bool {
        self.last_rekey_at.elapsed() >= self.rekey_interval
    }

    #[inline]
    fn frame_nonce(epoch: u32, seq: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&epoch.to_le_bytes());
        nonce[4..12].copy_from_slice(&seq.to_le_bytes());
        nonce
    }

    /// Constructs a `FrameHeader` with `flags::E2EE` and encrypts `plaintext` bound to
    /// the header's `(epoch, seq)` nonce and 28-byte header AD.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_frame(
        &mut self,
        opcode: Opcode,
        extra_flags: u8,
        lane: Lane,
        stream_id: u32,
        seq: u64,
        epoch: u32,
        plaintext: &[u8],
    ) -> Result<(FrameHeader, Vec<u8>), SecError> {
        let ct_len = plaintext
            .len()
            .checked_add(AEAD_TAG_LEN)
            .ok_or(SecError::InvalidFrameMeta("payload length overflow"))?;
        let header = FrameHeader::new(
            opcode,
            extra_flags | flags::E2EE,
            lane,
            stream_id,
            ct_len as u32,
            seq,
            epoch,
        );
        let ct = self.encrypt_frame(&header, plaintext)?;
        Ok((header, ct))
    }

    /// Encrypts `plaintext` under an already-built `FrameHeader` (must have `flags::E2EE`
    /// and `payload_len == plaintext.len() + AEAD_TAG_LEN`).
    pub fn encrypt_frame(
        &mut self,
        header: &FrameHeader,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SecError> {
        if (header.flags & flags::E2EE) == 0 {
            return Err(SecError::InvalidFrameMeta("E2EE flag not set on header"));
        }
        if header.payload_len as usize != plaintext.len() + AEAD_TAG_LEN {
            return Err(SecError::InvalidFrameMeta(
                "header payload_len != plaintext.len() + 16",
            ));
        }
        let cur = (header.epoch, header.seq);
        if let Some(prev) = self.last_sent {
            if cur <= prev {
                return Err(SecError::InvalidFrameMeta(
                    "non-monotonic tx (epoch, seq) nonce reuse prevented",
                ));
            }
        }
        let nonce = Self::frame_nonce(header.epoch, header.seq);
        let ad = header.ad_bytes();
        let ct = self.tx.encrypt_explicit_nonce(&nonce, &ad, plaintext)?;
        self.last_sent = Some(cur);
        self.tx_frames_since_rekey += 1;
        if self.tx_frames_since_rekey >= self.rekey_frame_limit {
            self.tx.rekey()?;
            self.tx_frames_since_rekey = 0;
            self.rekey_count += 1;
            self.last_rekey_at = Instant::now();
        }
        Ok(ct)
    }

    /// Decrypts and authenticates an inbound E2EE frame, enforcing strict monotonic `(epoch, seq)`
    /// replay & stale-epoch protection and verifying the 28-byte wire header as AEAD Associated Data.
    pub fn decrypt_frame(
        &mut self,
        header: &FrameHeader,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, SecError> {
        if (header.flags & flags::E2EE) == 0 {
            return Err(SecError::InvalidFrameMeta(
                "E2EE flag not set on inbound frame",
            ));
        }
        if ciphertext.len() < AEAD_TAG_LEN || header.payload_len as usize != ciphertext.len() {
            return Err(SecError::InvalidFrameMeta("ciphertext length mismatch"));
        }
        let cur = (header.epoch, header.seq);
        if let Some(prev) = self.last_recv {
            if cur <= prev {
                return Err(SecError::ReplayDetected {
                    expected_gt: prev.1,
                    got: header.seq,
                });
            }
        }
        let nonce = Self::frame_nonce(header.epoch, header.seq);
        let ad = header.ad_bytes();
        let pt = self.rx.decrypt_explicit_nonce(&nonce, &ad, ciphertext)?;

        // Update replay watermark and rekey counter only AFTER authentication succeeds
        self.last_recv = Some(cur);
        self.rx_frames_since_rekey += 1;
        if self.rx_frames_since_rekey >= self.rekey_frame_limit {
            self.rx.rekey()?;
            self.rx_frames_since_rekey = 0;
            self.rekey_count += 1;
            self.last_rekey_at = Instant::now();
        }
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_ik_handshake_and_frame_roundtrip() {
        let client_s = StaticKeypair::generate();
        let server_s = StaticKeypair::generate();
        let prologue = b"ZEP/1";

        let mut init =
            NoiseHandshake::new_ik_initiator(client_s.clone(), server_s.public_bytes(), prologue);
        let mut resp = NoiseHandshake::new_ik_responder(server_s.clone(), prologue);

        let m1 = init.write_message(b"client-hello").unwrap();
        let p1 = resp.read_message(&m1).unwrap();
        assert_eq!(p1, b"client-hello");
        assert_eq!(resp.remote_static_public(), Some(client_s.public_bytes()));

        let m2 = resp.write_message(b"server-hello").unwrap();
        let p2 = init.read_message(&m2).unwrap();
        assert_eq!(p2, b"server-hello");

        let mut c_sess = init.into_transport().unwrap();
        let mut s_sess = resp.into_transport().unwrap();
        assert_eq!(c_sess.handshake_hash(), s_sess.handshake_hash());

        let (hdr, ct) = c_sess
            .seal_frame(
                Opcode::Exec,
                flags::END_STREAM,
                Lane::ToolCall,
                1,
                10,
                1,
                b"secret-arg",
            )
            .unwrap();
        let pt = s_sess.decrypt_frame(&hdr, &ct).unwrap();
        assert_eq!(pt, b"secret-arg");

        let (rhdr, rct) = s_sess
            .seal_frame(
                Opcode::Result,
                flags::END_STREAM,
                Lane::ToolCall,
                1,
                10,
                1,
                b"secret-res",
            )
            .unwrap();
        let rpt = c_sess.decrypt_frame(&rhdr, &rct).unwrap();
        assert_eq!(rpt, b"secret-res");
    }

    #[test]
    fn noise_xx_handshake_mutual_auth() {
        let client_s = StaticKeypair::generate();
        let server_s = StaticKeypair::generate();
        let prologue = b"ZEP/1-XX";

        let mut init = NoiseHandshake::new_xx_initiator(client_s.clone(), prologue);
        let mut resp = NoiseHandshake::new_xx_responder(server_s.clone(), prologue);

        let m1 = init.write_message(b"m1").unwrap();
        assert_eq!(resp.read_message(&m1).unwrap(), b"m1");

        let m2 = resp.write_message(b"m2").unwrap();
        assert_eq!(init.read_message(&m2).unwrap(), b"m2");
        assert_eq!(init.remote_static_public(), Some(server_s.public_bytes()));

        let m3 = init.write_message(b"m3").unwrap();
        assert_eq!(resp.read_message(&m3).unwrap(), b"m3");
        assert_eq!(resp.remote_static_public(), Some(client_s.public_bytes()));

        let mut c_sess = init.into_transport().unwrap();
        let mut s_sess = resp.into_transport().unwrap();
        assert_eq!(c_sess.handshake_hash(), s_sess.handshake_hash());

        let (hdr, ct) = c_sess
            .seal_frame(
                Opcode::Exec,
                flags::END_STREAM,
                Lane::ToolCall,
                7,
                1,
                1,
                b"xx-ok",
            )
            .unwrap();
        assert_eq!(s_sess.decrypt_frame(&hdr, &ct).unwrap(), b"xx-ok");
    }

    #[test]
    fn tampered_ciphertext_and_header_ad_rejected() {
        let client_s = StaticKeypair::generate();
        let server_s = StaticKeypair::generate();
        let mut init =
            NoiseHandshake::new_ik_initiator(client_s, server_s.public_bytes(), b"ZEP/1");
        let mut resp = NoiseHandshake::new_ik_responder(server_s, b"ZEP/1");
        let m1 = init.write_message(&[]).unwrap();
        resp.read_message(&m1).unwrap();
        let m2 = resp.write_message(&[]).unwrap();
        init.read_message(&m2).unwrap();

        let mut c_sess = init.into_transport().unwrap();
        let mut s_sess = resp.into_transport().unwrap();

        let (hdr, ct) = c_sess
            .seal_frame(
                Opcode::Exec,
                flags::END_STREAM,
                Lane::ToolCall,
                1,
                1,
                1,
                b"hello",
            )
            .unwrap();

        // 1. Tamper 1 bit in ciphertext
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert_eq!(
            s_sess.decrypt_frame(&hdr, &bad_ct),
            Err(SecError::AeadFailed)
        );

        // 2. Tamper header metadata (stream_id bound in AD)
        let bad_hdr = FrameHeader::new(
            hdr.opcode,
            hdr.flags,
            hdr.lane,
            hdr.stream_id + 1,
            hdr.payload_len,
            hdr.seq,
            hdr.epoch,
        );
        assert_eq!(
            s_sess.decrypt_frame(&bad_hdr, &ct),
            Err(SecError::AeadFailed)
        );

        // 3. Original untouched frame still decrypts cleanly (failed decrypts did not advance replay watermark)
        assert_eq!(s_sess.decrypt_frame(&hdr, &ct).unwrap(), b"hello");

        // 4. Replaying the exact same frame is rejected
        assert_eq!(
            s_sess.decrypt_frame(&hdr, &ct),
            Err(SecError::ReplayDetected {
                expected_gt: 1,
                got: 1
            })
        );
    }

    #[test]
    fn automatic_periodic_rekeying_stays_in_sync() {
        let client_s = StaticKeypair::generate();
        let server_s = StaticKeypair::generate();
        let mut init =
            NoiseHandshake::new_ik_initiator(client_s, server_s.public_bytes(), b"ZEP/1");
        let mut resp = NoiseHandshake::new_ik_responder(server_s, b"ZEP/1");
        let m1 = init.write_message(&[]).unwrap();
        resp.read_message(&m1).unwrap();
        let m2 = resp.write_message(&[]).unwrap();
        init.read_message(&m2).unwrap();

        let mut c_sess = init.into_transport().unwrap().with_rekey_frame_limit(5);
        let mut s_sess = resp.into_transport().unwrap().with_rekey_frame_limit(5);

        for seq in 1..=23u64 {
            let msg = format!("frame-{seq}");
            let (hdr, ct) = c_sess
                .seal_frame(
                    Opcode::Data,
                    flags::NONE,
                    Lane::BulkStream,
                    1,
                    seq,
                    1,
                    msg.as_bytes(),
                )
                .unwrap();
            let pt = s_sess.decrypt_frame(&hdr, &ct).unwrap();
            assert_eq!(pt, msg.as_bytes());
        }
        assert_eq!(c_sess.rekey_count(), 4);
        assert_eq!(s_sess.rekey_count(), 4);
    }

    #[test]
    fn audit_regression_tx_nonce_reuse_epoch_rollover_and_handshake_rollback() {
        let client_s = StaticKeypair::generate();
        let server_s = StaticKeypair::generate();
        let mut init =
            NoiseHandshake::new_ik_initiator(client_s, server_s.public_bytes(), b"ZEP/1");
        let mut resp = NoiseHandshake::new_ik_responder(server_s, b"ZEP/1");
        let m1 = init.write_message(&[]).unwrap();

        // 1. Corrupt msg1 fails without corrupting responder SymmetricState; valid m1 still succeeds.
        let mut bad_m1 = m1.clone();
        bad_m1[40] ^= 0xFF;
        assert!(resp.read_message(&bad_m1).is_err());
        assert!(resp.read_message(&m1).is_ok());

        let m2 = resp.write_message(&[]).unwrap();
        init.read_message(&m2).unwrap();
        let mut c_sess = init.into_transport().unwrap();
        let mut s_sess = resp.into_transport().unwrap();

        // 2. Duplicate TX (epoch=1, seq=7) MUST be rejected to prevent ChaCha20 keystream reuse.
        let (h1, ct1) = c_sess
            .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 7, 1, b"ATTACK-AT-DAWN")
            .unwrap();
        assert!(matches!(
            c_sess.seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 7, 1, b"DEFEND-AT-DUSK"),
            Err(SecError::InvalidFrameMeta(_))
        ));
        assert_eq!(s_sess.decrypt_frame(&h1, &ct1).unwrap(), b"ATTACK-AT-DAWN");

        // 3. Epoch increment (epoch=2, seq=1) succeeds after (epoch=1, seq=7),
        //    and stale epoch (epoch=1, seq=99) is rejected as replay.
        let (h2, ct2) = c_sess
            .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 1, 2, b"epoch-2")
            .unwrap();
        assert_eq!(s_sess.decrypt_frame(&h2, &ct2).unwrap(), b"epoch-2");
        assert!(matches!(
            c_sess.seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 99, 1, b"stale"),
            Err(SecError::InvalidFrameMeta(_))
        ));
    }

    #[test]
    fn hybrid_pq_ik_handshake_succeeds_and_rejects_mismatched_pq_secret() {
        let server_s = StaticKeypair::generate();
        let client_s = StaticKeypair::generate();
        let pq_secret = [0x5Au8; 32];

        // 0. All-zero PQ shared secret MUST be rejected
        assert_eq!(
            NoiseHandshake::new_hybrid_ik_initiator(
                client_s.clone(),
                server_s.public_bytes(),
                &[0u8; 32],
                b"ZEP/7.0",
            )
            .err(),
            Some(SecError::InvalidDhKey)
        );
        assert_eq!(
            NoiseHandshake::new_hybrid_ik_responder(server_s.clone(), &[0u8; 32], b"ZEP/7.0").err(),
            Some(SecError::InvalidDhKey)
        );

        // 1. Matching PQ shared secret -> full handshake & E2EE frame round-trip succeeds
        let mut init = NoiseHandshake::new_hybrid_ik_initiator(
            client_s.clone(),
            server_s.public_bytes(),
            &pq_secret,
            b"ZEP/7.0",
        )
        .unwrap();
        let mut resp =
            NoiseHandshake::new_hybrid_ik_responder(server_s.clone(), &pq_secret, b"ZEP/7.0")
                .unwrap();
        let m1 = init.write_message(b"pq-hello").unwrap();
        assert_eq!(resp.read_message(&m1).unwrap(), b"pq-hello");
        let m2 = resp.write_message(b"pq-ack").unwrap();
        assert_eq!(init.read_message(&m2).unwrap(), b"pq-ack");

        let mut c_sess = init.into_transport().unwrap();
        let mut s_sess = resp.into_transport().unwrap();
        assert_eq!(c_sess.handshake_hash(), s_sess.handshake_hash());
        let (h, ct) = c_sess
            .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, 1, 1, b"post-quantum-ok")
            .unwrap();
        assert_eq!(s_sess.decrypt_frame(&h, &ct).unwrap(), b"post-quantum-ok");

        // Reserved REKEY_MAX_NONCE (epoch=0, seq=u64::MAX) MUST be rejected
        assert_eq!(
            c_sess
                .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, u64::MAX, 0, b"boom")
                .err(),
            Some(SecError::InvalidFrameMeta(
                "non-monotonic tx (epoch, seq) nonce reuse prevented"
            ))
        );
        // Fresh session attempting epoch=0, seq=u64::MAX directly MUST also be rejected
        let mut init_r =
            NoiseHandshake::new_ik_initiator(client_s.clone(), server_s.public_bytes(), b"ZEP/7.0");
        let mut resp_r = NoiseHandshake::new_ik_responder(server_s.clone(), b"ZEP/7.0");
        let rm1 = init_r.write_message(b"").unwrap();
        resp_r.read_message(&rm1).unwrap();
        let rm2 = resp_r.write_message(b"").unwrap();
        init_r.read_message(&rm2).unwrap();
        let mut c_fresh = init_r.into_transport().unwrap();
        assert_eq!(
            c_fresh
                .seal_frame(Opcode::Exec, 0, Lane::ToolCall, 1, u64::MAX, 0, b"boom")
                .err(),
            Some(SecError::InvalidFrameMeta("reserved rekey nonce forbidden"))
        );

        // 2. Different PQ shared secret -> responder MUST reject msg1 with AeadFailed
        let wrong_pq = [0xA5u8; 32];
        let mut init_bad = NoiseHandshake::new_hybrid_ik_initiator(
            client_s,
            server_s.public_bytes(),
            &pq_secret,
            b"ZEP/7.0",
        )
        .unwrap();
        let mut resp_bad =
            NoiseHandshake::new_hybrid_ik_responder(server_s, &wrong_pq, b"ZEP/7.0").unwrap();
        let m1_bad = init_bad.write_message(b"pq-hello").unwrap();
        assert_eq!(resp_bad.read_message(&m1_bad), Err(SecError::AeadFailed));
    }
}
