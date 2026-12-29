//! MTK SecCfg (security config / bootloader lock state) format parsing.
//!
//! Supported structures:
//! - **V3**: 16-byte `AND_SECCFG_v` info header + 44-byte header + SEJ-encrypted plaintext
//!   segment + `0x45454545` endflag. The SEJ cipher is a hardware/SEJ backend concern; this
//!   module parses the header and the decrypted plaintext structure (20 x `0x68` imginfo records,
//!   `siu_status` / `seccfg_status` / `seccfg_attr`, extension area) and exposes a
//!   [`SejDecryptor`] callback for cipher selection.
//! - **V4**: `0x4D4D4D4D` magic + 28-byte header + 32-byte SHA-256/AES tail at
//!   `seccfg_size - 0x20`.
//!
//! **Boundary**: no device protocol or HACC register code lives here. Signing/encrypting the
//! 28-byte header digest is delegated to a caller-supplied signer callback; helpers to build the
//! header/plaintext and pad the final image are provided.

use fs_toolkit_base::error::{Error, ErrorKind, Result};
use fs_toolkit_crypto::sha256;

/// Maximum accepted seccfg partition/image size.
pub const MAX_SECCFG_SIZE: usize = 16 * 1024 * 1024;
/// V4 header magic.
pub const SECCFG_V4_MAGIC: u32 = 0x4D4D_4D4D;
/// Common endflag.
pub const SECCFG_ENDFLAG: u32 = 0x4545_4545;
/// V3 info header (`AND_SECCFG_v` + 4 NUL bytes).
pub const SECCFG_V3_INFO_HEADER: [u8; 16] = *b"AND_SECCFG_v\0\0\0\0";
/// V3 magic stored at offset 16.
pub const SECCFG_V3_MAGIC: u32 = 0x4D4D_4D4D;
/// Number of imginfo records in V3 plaintext.
pub const IMG_COUNT: usize = 20;
/// Size of one V3 imginfo record.
pub const IMG_ENTRY_SIZE: usize = 0x68;
/// Length of the name field inside an imginfo record.
pub const IMG_NAME_LEN: usize = 32;
/// Length of the imginfo area (20 records).
pub const PLAIN_HEAD_LEN: usize = IMG_COUNT * IMG_ENTRY_SIZE;
/// Minimum plaintext length (imginfo area + siu/status/attr).
pub const PLAIN_MIN_LEN: usize = PLAIN_HEAD_LEN + 12;
/// Special alternate layout marker offset (`0x850`).
pub const ALT_MARKER_OFFSET: usize = 0x850;
/// Valid `seccfg_status`: image-info complete (`CCCC`).
pub const STATUS_COMPLETE: u32 = 0x4343_4343;
/// Valid `seccfg_status`: incomplete (`IIII`).
pub const STATUS_INCOMPLETE: u32 = 0x4949_4949;
/// Minimum plaintext score accepted from `best_plain`.
pub const MIN_PLAIN_SCORE: u32 = 40;

/// Known image names used to score decrypted plaintext candidates.
const KNOWN_IMAGES: &[&str] = &[
    "preloader",
    "boot",
    "recovery",
    "system",
    "vendor",
    "lk",
    "tee",
    "logo",
    "dtbo",
    "vbmeta",
    "super",
    "userdata",
    "md1img",
    "scp",
    "sspm",
    "spmfw",
    "gz",
    "mcupm",
    "pi_img",
    "cam_vpu1",
];

/// Bootloader lock state decoded from the seccfg attribute word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    Locked,
    Unlocked,
    Unknown(u32),
}

impl LockState {
    pub fn from_attr(attr: u32) -> Self {
        match attr {
            0x4444_4444 => LockState::Unlocked,
            0x3333_3333 => LockState::Locked,
            0x6000..=0x6003 => LockState::Locked,
            other => LockState::Unknown(other),
        }
    }
    pub fn is_locked(self) -> bool {
        matches!(self, LockState::Locked)
    }
    pub fn is_unlocked(self) -> bool {
        matches!(self, LockState::Unlocked)
    }
    pub fn label(self) -> &'static str {
        match self {
            LockState::Locked => "Locked",
            LockState::Unlocked => "Unlocked",
            LockState::Unknown(_) => "Unknown",
        }
    }
}

/// Leading 4-byte marker in decrypted V3 plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainMarker {
    /// `IIII`: normal image info section.
    Img,
    /// `CCCC`: config section.
    Cfg,
    /// All zero: some platforms omit the marker.
    Zero,
    Other,
}

impl PlainMarker {
    pub fn of(head: &[u8]) -> Self {
        match head.get(..4) {
            Some(b"IIII") => PlainMarker::Img,
            Some(b"CCCC") => PlainMarker::Cfg,
            Some([0, 0, 0, 0]) => PlainMarker::Zero,
            _ => PlainMarker::Other,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PlainMarker::Img => "IIII",
            PlainMarker::Cfg => "CCCC",
            PlainMarker::Zero => "0000",
            PlainMarker::Other => "????",
        }
    }
    pub fn bytes(self) -> [u8; 4] {
        match self {
            PlainMarker::Img => *b"IIII",
            PlainMarker::Cfg => *b"CCCC",
            PlainMarker::Zero => [0; 4],
            PlainMarker::Other => [0x3F; 4],
        }
    }
}

/// One imginfo record (keeps the raw 0x68 bytes for byte-identical write-back).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImgInfo {
    pub raw: [u8; IMG_ENTRY_SIZE],
    pub name: String,
    /// Metadata words after the name field (little-endian u32), for diagnostics.
    pub words: Vec<u32>,
}

impl ImgInfo {
    fn parse(raw: [u8; IMG_ENTRY_SIZE]) -> Self {
        let name_end = raw[..IMG_NAME_LEN]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(IMG_NAME_LEN);
        let name = String::from_utf8_lossy(&raw[..name_end]).to_string();
        let mut words = Vec::new();
        let mut off = IMG_NAME_LEN;
        while off + 4 <= IMG_ENTRY_SIZE {
            words.push(u32::from_le_bytes(
                raw[off..off + 4].try_into().expect("len=4"),
            ));
            off += 4;
        }
        ImgInfo { raw, name, words }
    }

    /// Construct an imginfo record from a name and metadata words.
    pub fn new(name: &str, words: &[u32]) -> Result<Self> {
        if name.len() > IMG_NAME_LEN {
            return Err(Error::kind(
                "imginfo name exceeds 32 bytes",
                ErrorKind::Length,
            ));
        }
        let mut raw = [0u8; IMG_ENTRY_SIZE];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        for (i, w) in words
            .iter()
            .take((IMG_ENTRY_SIZE - IMG_NAME_LEN) / 4)
            .enumerate()
        {
            let o = IMG_NAME_LEN + i * 4;
            raw[o..o + 4].copy_from_slice(&w.to_le_bytes());
        }
        Ok(ImgInfo::parse(raw))
    }

    fn name_plausible(&self) -> bool {
        if self.name.is_empty() || self.name.len() > IMG_NAME_LEN {
            return false;
        }
        let mut has_alpha = false;
        for b in self.name.bytes() {
            match b {
                b'a'..=b'z' | b'A'..=b'Z' => has_alpha = true,
                b'0'..=b'9' | b'_' | b'-' | b'.' | b'/' | b' ' => {}
                _ => return false,
            }
        }
        has_alpha
    }
}

/// Decrypted V3 plaintext structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecCfgPlain {
    /// Offset of the marker (0 normally, `0x850` for the alternate layout).
    pub marker_offset: usize,
    pub marker: PlainMarker,
    pub imgs: Vec<ImgInfo>,
    pub siu_status: u32,
    pub status: u32,
    pub attr: u32,
    pub len: usize,
    /// Raw extension bytes preserved verbatim for write-back.
    pub ext: Vec<u8>,
    /// Confidence score 0..=100.
    pub score: u32,
}

impl SecCfgPlain {
    pub fn lock_state(&self) -> LockState {
        LockState::from_attr(self.attr)
    }

    /// Non-empty image names, excluding marker blocks and placeholder records.
    pub fn non_empty_names(&self) -> Vec<&str> {
        self.imgs
            .iter()
            .filter(|i| !i.name.is_empty() && !matches!(i.name.as_str(), "IIII" | "CCCC" | "FFFF"))
            .map(|i| i.name.as_str())
            .collect()
    }
}

fn locate_plain(dec: &[u8]) -> Option<usize> {
    if dec.len() >= PLAIN_MIN_LEN && PlainMarker::of(dec) != PlainMarker::Other {
        return Some(0);
    }
    if dec.len() >= ALT_MARKER_OFFSET + 4
        && PlainMarker::of(&dec[ALT_MARKER_OFFSET..]) != PlainMarker::Other
    {
        return Some(ALT_MARKER_OFFSET);
    }
    None
}

fn score_plain(p: &SecCfgPlain) -> u32 {
    let mut score = 0u32;
    score += match p.marker {
        PlainMarker::Img | PlainMarker::Cfg => 30,
        PlainMarker::Zero => 12,
        PlainMarker::Other => 0,
    };
    let plausible = p.imgs.iter().filter(|i| i.name_plausible()).count() as u32;
    score += (plausible * 6).min(35);
    let known = p
        .imgs
        .iter()
        .filter(|i| {
            !i.name.is_empty() && KNOWN_IMAGES.iter().any(|k| i.name.eq_ignore_ascii_case(k))
        })
        .count() as u32;
    score += (known * 5).min(25);
    if matches!(p.status, STATUS_COMPLETE | STATUS_INCOMPLETE) {
        score += 10;
    }
    score += match LockState::from_attr(p.attr) {
        LockState::Locked | LockState::Unlocked => 8,
        LockState::Unknown(_) => 0,
    };
    if p.marker_offset != 0 {
        score = score.saturating_sub(10);
    }
    score.min(100)
}

/// Parse a decrypted V3 plaintext buffer into a structured [`SecCfgPlain`].
pub fn parse_plain(decrypted: &[u8]) -> Result<SecCfgPlain> {
    if decrypted.len() > MAX_SECCFG_SIZE {
        return Err(Error::kind("seccfg plaintext too large", ErrorKind::Length));
    }
    let base = locate_plain(decrypted).ok_or_else(|| {
        Error::kind(
            "seccfg V3 plaintext does not contain a recognizable marker (IIII/CCCC/0000)",
            ErrorKind::Invalid,
        )
    })?;
    let mut imgs = Vec::with_capacity(IMG_COUNT);
    for i in 0..IMG_COUNT {
        let off = base + i * IMG_ENTRY_SIZE;
        let mut raw = [0u8; IMG_ENTRY_SIZE];
        raw.copy_from_slice(&decrypted[off..off + IMG_ENTRY_SIZE]);
        imgs.push(ImgInfo::parse(raw));
    }
    let tail = base + PLAIN_HEAD_LEN;
    let siu_status = u32::from_le_bytes(decrypted[tail..tail + 4].try_into().expect("len=4"));
    let status = u32::from_le_bytes(decrypted[tail + 4..tail + 8].try_into().expect("len=4"));
    let attr = u32::from_le_bytes(decrypted[tail + 8..tail + 12].try_into().expect("len=4"));
    let ext = decrypted[tail + 12..].to_vec();
    let mut p = SecCfgPlain {
        marker_offset: base,
        marker: PlainMarker::of(&decrypted[base..]),
        imgs,
        siu_status,
        status,
        attr,
        len: decrypted.len(),
        ext,
        score: 0,
    };
    p.score = score_plain(&p);
    Ok(p)
}

/// Pick the highest-scoring candidate decryption whose score is at least `min_score`.
pub fn best_plain(
    candidates: Vec<(String, Vec<u8>)>,
    min_score: u32,
) -> Option<(String, SecCfgPlain)> {
    let mut best: Option<(String, SecCfgPlain)> = None;
    for (hwtype, dec) in candidates {
        let Ok(p) = parse_plain(&dec) else { continue };
        if p.score < min_score {
            continue;
        }
        if best.as_ref().is_none_or(|(_, cur)| p.score > cur.score) {
            best = Some((hwtype, p));
        }
    }
    best
}

/// Construct a V3 plaintext buffer from structured parts.
///
/// `images` are placed after the marker record (at entry 1), so at most 19 are accepted; entry
/// 0 contains the 4-byte `marker` (normally `IIII`) followed by zeros.
pub fn build_v3_plain(
    marker: &[u8; 4],
    images: &[ImgInfo],
    siu_status: u32,
    status: u32,
    attr: u32,
    ext: &[u8],
) -> Result<Vec<u8>> {
    if images.len() > IMG_COUNT - 1 {
        return Err(Error::kind(
            format!(
                "too many V3 imginfo entries: {} > {}",
                images.len(),
                IMG_COUNT - 1
            ),
            ErrorKind::Length,
        ));
    }
    let total = PLAIN_MIN_LEN
        .checked_add(ext.len())
        .ok_or_else(|| Error::kind("seccfg plaintext size overflow", ErrorKind::Length))?;
    if total > MAX_SECCFG_SIZE {
        return Err(Error::kind("seccfg plaintext too large", ErrorKind::Length));
    }
    let mut out = vec![0u8; total];
    out[..4].copy_from_slice(marker);
    for (i, img) in images.iter().enumerate() {
        let off = (i + 1) * IMG_ENTRY_SIZE;
        out[off..off + IMG_ENTRY_SIZE].copy_from_slice(&img.raw);
    }
    let tail = PLAIN_HEAD_LEN;
    out[tail..tail + 4].copy_from_slice(&siu_status.to_le_bytes());
    out[tail + 4..tail + 8].copy_from_slice(&status.to_le_bytes());
    out[tail + 8..tail + 12].copy_from_slice(&attr.to_le_bytes());
    out[tail + 12..].copy_from_slice(ext);
    Ok(out)
}

/// Decryptor abstraction for the SEJ cipher family (SW / V2 / V3 / V4).
///
/// Implementations with a device/HACC backend or a software SEJ cipher supply candidates by
/// hwtype label; returning `None` means the cipher is unavailable for that label.
pub trait SejDecryptor {
    fn decrypt(&mut self, hwtype: &str, ciphertext: &[u8]) -> Option<Vec<u8>>;
}

/// Parsed V4 seccfg structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecCfgV4 {
    pub magic: u32,
    pub seccfg_ver: u32,
    pub seccfg_size: u32,
    pub lock_state: u32,
    pub dm_verity_state: u32,
    pub sboot_runtime: u32,
    pub endflag: u32,
    /// `"SW"` when a supplied decryptor confirms the SW cipher; otherwise `"V4"` (HACC).
    pub hwtype: String,
    /// 32-byte hash tail at `seccfg_size - 0x20`.
    pub hash: [u8; 32],
}

impl SecCfgV4 {
    /// Parse V4 without any decryptor (hwtype defaults to `"V4"`).
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_with_decryptor(data, None)
    }

    fn parse_with_decryptor(data: &[u8], dec: Option<&mut dyn SejDecryptor>) -> Result<Self> {
        if data.len() > MAX_SECCFG_SIZE {
            return Err(Error::kind("seccfg too large", ErrorKind::Length));
        }
        if data.len() < 28 {
            return Err(Error::kind(
                "seccfg data too small to parse a V4 header",
                ErrorKind::Length,
            ));
        }
        let magic = u32::from_le_bytes(data[0..4].try_into().expect("len=4"));
        let ver = u32::from_le_bytes(data[4..8].try_into().expect("len=4"));
        let size = u32::from_le_bytes(data[8..12].try_into().expect("len=4"));
        let lock = u32::from_le_bytes(data[12..16].try_into().expect("len=4"));
        let dm = u32::from_le_bytes(data[16..20].try_into().expect("len=4"));
        let sboot = u32::from_le_bytes(data[20..24].try_into().expect("len=4"));
        let endflag = u32::from_le_bytes(data[24..28].try_into().expect("len=4"));
        if magic != SECCFG_V4_MAGIC || endflag != SECCFG_ENDFLAG {
            return Err(Error::kind(
                format!("not a V4 seccfg structure (magic=0x{magic:08X}, endflag=0x{endflag:08X})"),
                ErrorKind::BadMagic,
            ));
        }
        let size_usize = size as usize;
        if size_usize < 0x3C || size_usize > data.len() {
            return Err(Error::kind(
                format!(
                    "V4 seccfg_size {size} invalid (need 0x3C..={:#X})",
                    data.len()
                ),
                ErrorKind::Length,
            ));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&data[size_usize - 0x20..size_usize]);
        let header28: [u8; 28] = data[..28].try_into().expect("len=28");
        let expected = sha256::digest(&header28);
        let hwtype = if let Some(d) = dec {
            if let Some(plain) = d.decrypt("SW", &hash)
                && plain.len() >= 32
                && plain[..32] == expected[..]
            {
                "SW".to_string()
            } else {
                "V4".to_string()
            }
        } else {
            "V4".to_string()
        };
        Ok(SecCfgV4 {
            magic,
            seccfg_ver: ver,
            seccfg_size: size,
            lock_state: lock,
            dm_verity_state: dm,
            sboot_runtime: sboot,
            endflag,
            hwtype,
            hash,
        })
    }
}

/// V3 header fields plus the raw encrypted body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecCfgV3Header {
    pub info_header: [u8; 16],
    pub magic: u32,
    pub seccfg_ver: u32,
    pub seccfg_size: u32,
    pub seccfg_enc_offset: u32,
    pub seccfg_enc_len: u32,
    pub sw_sec_lock_try: u8,
    pub sw_sec_lock_done: u8,
    pub page_size: u16,
    pub page_count: u32,
    pub endflag: u32,
    /// SEJ ciphertext between the 44-byte header and the endflag.
    pub encrypted: Vec<u8>,
}

impl SecCfgV3Header {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_SECCFG_SIZE {
            return Err(Error::kind("seccfg too large", ErrorKind::Length));
        }
        if data.len() < 44 {
            return Err(Error::kind("seccfg V3 data too small", ErrorKind::Length));
        }
        let info_header: [u8; 16] = data[0..16].try_into().expect("len=16");
        if info_header != SECCFG_V3_INFO_HEADER {
            return Err(Error::kind(
                "Not a V3 seccfg structure",
                ErrorKind::BadMagic,
            ));
        }
        let magic = u32::from_le_bytes(data[16..20].try_into().expect("len=4"));
        if magic != SECCFG_V3_MAGIC {
            return Err(Error::kind("seccfg V3 magic mismatch", ErrorKind::BadMagic));
        }
        let ver = u32::from_le_bytes(data[20..24].try_into().expect("len=4"));
        let size = u32::from_le_bytes(data[24..28].try_into().expect("len=4"));
        let enc_off = u32::from_le_bytes(data[28..32].try_into().expect("len=4"));
        let enc_len = u32::from_le_bytes(data[32..36].try_into().expect("len=4"));
        let sw_try = data[36];
        let sw_done = data[37];
        let page_size = u16::from_le_bytes(data[38..40].try_into().expect("len=2"));
        let page_count = u32::from_le_bytes(data[40..44].try_into().expect("len=4"));
        const HEAD_LEN: usize = 0x2C;
        let body_len = (size as usize).checked_sub(HEAD_LEN + 4).ok_or_else(|| {
            Error::kind(
                format!("seccfg V3 size field invalid: {size}"),
                ErrorKind::Length,
            )
        })?;
        let body_end = HEAD_LEN
            .checked_add(body_len)
            .ok_or_else(|| Error::kind("seccfg V3 body overflow", ErrorKind::Length))?;
        if body_len == 0 || body_end + 4 > data.len() {
            return Err(Error::kind(
                format!(
                    "seccfg V3 encrypted segment out of range: size={size}, data length={}",
                    data.len()
                ),
                ErrorKind::Length,
            ));
        }
        let encrypted = data[HEAD_LEN..body_end].to_vec();
        let endflag = u32::from_le_bytes(data[body_end..body_end + 4].try_into().expect("len=4"));
        if endflag != SECCFG_ENDFLAG {
            return Err(Error::kind(
                "seccfg V3 endflag mismatch",
                ErrorKind::BadMagic,
            ));
        }
        Ok(SecCfgV3Header {
            info_header,
            magic,
            seccfg_ver: ver,
            seccfg_size: size,
            seccfg_enc_offset: enc_off,
            seccfg_enc_len: enc_len,
            sw_sec_lock_try: sw_try,
            sw_sec_lock_done: sw_done,
            page_size,
            page_count,
            endflag,
            encrypted,
        })
    }

    /// Build a canonical V3 header from the layout parameters.
    ///
    /// `info_header`, `magic` and `endflag` receive the standard constants, `seccfg_enc_offset`
    /// and the software-lock flags are zero, and no payload is attached yet. `seccfg_size` stays
    /// 0 until a payload is attached with [`SecCfgV3Header::with_payload`] or written by
    /// [`build_v3_image`].
    pub fn new(seccfg_ver: u32, enc_len: u32, page_size: u16, page_count: u32) -> Self {
        Self {
            info_header: SECCFG_V3_INFO_HEADER,
            magic: SECCFG_V3_MAGIC,
            seccfg_ver,
            seccfg_size: 0,
            seccfg_enc_offset: 0,
            seccfg_enc_len: enc_len,
            sw_sec_lock_try: 0,
            sw_sec_lock_done: 0,
            page_size,
            page_count,
            endflag: SECCFG_ENDFLAG,
            encrypted: Vec::new(),
        }
    }

    /// Derive a header for a rewritten image, keeping the device layout fields.
    ///
    /// `seccfg_ver`, `seccfg_enc_offset`, both software-lock flags and the page geometry are
    /// copied from `self`; `seccfg_enc_len` is replaced by `enc_len`, `encrypted` by the new body
    /// and `seccfg_size` is recomputed as `0x2C + encrypted.len() + 4`.
    pub fn with_payload(&self, enc_len: u32, encrypted: Vec<u8>) -> Result<Self> {
        if encrypted.is_empty() {
            return Err(Error::kind(
                "seccfg V3 encrypted body is empty",
                ErrorKind::Length,
            ));
        }
        let body_len = u32::try_from(encrypted.len())
            .map_err(|_| Error::kind("seccfg V3 body too large", ErrorKind::Length))?;
        let size = 0x2Cu32
            .checked_add(body_len)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| Error::kind("seccfg V3 size overflow", ErrorKind::Length))?;
        if size as usize > MAX_SECCFG_SIZE {
            return Err(Error::kind("seccfg V3 image too large", ErrorKind::Length));
        }
        let mut header = self.clone();
        header.seccfg_enc_len = enc_len;
        header.seccfg_size = size;
        header.encrypted = encrypted;
        Ok(header)
    }
}

/// Parsed V3 seccfg: header + optional decrypted plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecCfgV3 {
    pub header: SecCfgV3Header,
    /// Cipher label chosen by the supplied [`SejDecryptor`] (`SW`/`V2`/`V3`/`V4`).
    pub hwtype: Option<String>,
    pub plain: Option<SecCfgPlain>,
    /// True when plaintext uses the alternate `0x850` marker layout (read-only support).
    pub alt_layout: bool,
}

impl SecCfgV3 {
    pub fn imginfo(&self) -> Vec<ImgInfo> {
        self.plain
            .as_ref()
            .map(|p| p.imgs.clone())
            .unwrap_or_default()
    }
    pub fn siu_status(&self) -> Option<u32> {
        self.plain.as_ref().map(|p| p.siu_status)
    }
    pub fn status(&self) -> Option<u32> {
        self.plain.as_ref().map(|p| p.status)
    }
    pub fn attr(&self) -> Option<u32> {
        self.plain.as_ref().map(|p| p.attr)
    }
    pub fn lock_state(&self) -> Option<LockState> {
        self.plain.as_ref().map(|p| p.lock_state())
    }
}

/// Parsed seccfg image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecCfgImage {
    V3(SecCfgV3),
    V4(SecCfgV4),
}

impl SecCfgImage {
    /// Parse the structure; V3 plaintext remains encrypted (`plain = None`).
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_with_decryptor(data, None)
    }

    /// Parse and, for V3, try all four SEJ cipher labels via `decryptor`.
    pub fn parse_with(data: &[u8], decryptor: &mut dyn SejDecryptor) -> Result<Self> {
        Self::parse_with_decryptor(data, Some(decryptor))
    }

    fn parse_with_decryptor(data: &[u8], dec: Option<&mut dyn SejDecryptor>) -> Result<Self> {
        if data.len() > MAX_SECCFG_SIZE {
            return Err(Error::kind("seccfg too large", ErrorKind::Length));
        }
        if data.len() >= 16 && data[..16] == SECCFG_V3_INFO_HEADER {
            let header = SecCfgV3Header::parse(data)?;
            let mut v3 = SecCfgV3 {
                header,
                hwtype: None,
                plain: None,
                alt_layout: false,
            };
            if let Some(d) = dec {
                let mut candidates = Vec::new();
                for label in ["SW", "V2", "V3", "V4"] {
                    if let Some(plain) = d.decrypt(label, &v3.header.encrypted) {
                        candidates.push((label.to_string(), plain));
                    }
                }
                let (hwtype, plain) = best_plain(candidates, MIN_PLAIN_SCORE).ok_or_else(|| {
                    Error::kind(
                        "Cannot identify the seccfg V3 encryption type (none of the four decryption results looks like valid plaintext)",
                        ErrorKind::Invalid,
                    )
                })?;
                v3.alt_layout = plain.marker_offset != 0;
                v3.hwtype = Some(hwtype);
                v3.plain = Some(plain);
            }
            return Ok(SecCfgImage::V3(v3));
        }
        if data.len() >= 28
            && u32::from_le_bytes(data[0..4].try_into().expect("len=4")) == SECCFG_V4_MAGIC
        {
            return Ok(SecCfgImage::V4(SecCfgV4::parse_with_decryptor(data, dec)?));
        }
        Err(Error::kind(
            "Cannot identify the seccfg format (neither V3 nor V4)",
            ErrorKind::Unrecognized,
        ))
    }

    pub fn version(&self) -> u8 {
        match self {
            SecCfgImage::V3(_) => 3,
            SecCfgImage::V4(_) => 4,
        }
    }
}

/// Structured inspection result for a seccfg image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecCfgInfo {
    /// 3 or 4.
    pub version: u8,
    /// `SW` / `V2` / `V3` / `V4` (for encrypted V3 without a decryptor: `"Unknown"`).
    pub hwtype: String,
    pub lock_state: LockState,
    pub lock_state_raw: u32,
    pub dm_verity_state: Option<u32>,
    pub sboot_runtime: Option<u32>,
    pub imginfo: Vec<ImgInfo>,
    pub siu_status: Option<u32>,
    pub status: Option<u32>,
    pub alt_layout: bool,
    pub plain_score: Option<u32>,
    pub seccfg_ver: u32,
    pub seccfg_size: u32,
    pub sw_sec_lock_try: Option<u8>,
    pub sw_sec_lock_done: Option<u8>,
}

impl SecCfgInfo {
    pub fn from_image(img: &SecCfgImage) -> Self {
        match img {
            SecCfgImage::V4(v4) => SecCfgInfo {
                version: 4,
                hwtype: v4.hwtype.clone(),
                lock_state: match v4.lock_state {
                    1 => LockState::Locked,
                    3 => LockState::Unlocked,
                    0 => LockState::Unknown(0),
                    other => LockState::Unknown(other),
                },
                lock_state_raw: v4.lock_state,
                dm_verity_state: Some(v4.dm_verity_state),
                sboot_runtime: Some(v4.sboot_runtime),
                imginfo: Vec::new(),
                siu_status: None,
                status: None,
                alt_layout: false,
                plain_score: None,
                seccfg_ver: v4.seccfg_ver,
                seccfg_size: v4.seccfg_size,
                sw_sec_lock_try: None,
                sw_sec_lock_done: None,
            },
            SecCfgImage::V3(v3) => {
                let (lock, raw_lock, imginfo, siu, status, score) = match &v3.plain {
                    Some(p) => (
                        p.lock_state(),
                        p.attr,
                        p.imgs.clone(),
                        Some(p.siu_status),
                        Some(p.status),
                        Some(p.score),
                    ),
                    None => (LockState::Unknown(0), 0, Vec::new(), None, None, None),
                };
                SecCfgInfo {
                    version: 3,
                    hwtype: v3.hwtype.clone().unwrap_or_else(|| "Unknown".into()),
                    lock_state: lock,
                    lock_state_raw: raw_lock,
                    dm_verity_state: None,
                    sboot_runtime: None,
                    imginfo,
                    siu_status: siu,
                    status,
                    alt_layout: v3.alt_layout,
                    plain_score: score,
                    seccfg_ver: v3.header.seccfg_ver,
                    seccfg_size: v3.header.seccfg_size,
                    sw_sec_lock_try: Some(v3.header.sw_sec_lock_try),
                    sw_sec_lock_done: Some(v3.header.sw_sec_lock_done),
                }
            }
        }
    }
}

/// Inspect a seccfg image without decrypting V3 plaintext.
pub fn inspect(data: &[u8]) -> Result<SecCfgInfo> {
    let img = SecCfgImage::parse(data)?;
    Ok(SecCfgInfo::from_image(&img))
}

/// Inspect a seccfg image, using `decryptor` for V3 plaintext / V4 SW detection.
pub fn inspect_with(data: &[u8], decryptor: &mut dyn SejDecryptor) -> Result<SecCfgInfo> {
    let img = SecCfgImage::parse_with(data, decryptor)?;
    Ok(SecCfgInfo::from_image(&img))
}

/// Build a 28-byte V4 header with the lock state set for `lockflag` (`"unlock"` / `"lock"`).
///
/// Mirrors mtkclient semantics: unlocking sets lock_state=3, locking sets 1, and both reset
/// `dm_verity_state` and `sboot_runtime` to 0.
pub fn build_v4_header(v4: &SecCfgV4, lockflag: &str) -> Result<[u8; 28]> {
    let (new_lock, new_dm, new_sboot) = match lockflag {
        "unlock" => {
            if v4.lock_state == 3 {
                return Err(Error::kind("Device unlocked", ErrorKind::Invalid));
            }
            (3u32, 0u32, 0u32)
        }
        "lock" => {
            if v4.lock_state == 1 {
                return Err(Error::kind("Device locked", ErrorKind::Invalid));
            }
            (1u32, 0u32, 0u32)
        }
        _ => return Err(Error::kind("Invalid lockflag", ErrorKind::Invalid)),
    };
    let mut h = [0u8; 28];
    h[0..4].copy_from_slice(&v4.magic.to_le_bytes());
    h[4..8].copy_from_slice(&v4.seccfg_ver.to_le_bytes());
    h[8..12].copy_from_slice(&v4.seccfg_size.to_le_bytes());
    h[12..16].copy_from_slice(&new_lock.to_le_bytes());
    h[16..20].copy_from_slice(&new_dm.to_le_bytes());
    h[20..24].copy_from_slice(&new_sboot.to_le_bytes());
    h[24..28].copy_from_slice(&v4.endflag.to_le_bytes());
    Ok(h)
}

/// SHA-256 digest of the 28-byte V4 header (the value that must be stored in the V4 tail).
pub fn v4_header_digest(header: &[u8; 28]) -> [u8; 32] {
    sha256::digest(header)
}

/// Sign/encrypt a V4 header digest with a caller-supplied signer callback.
///
/// `signer(hwtype, digest)` returns the SEJ-encrypted/signed tail; only the first 32 bytes are
/// kept (must be at least 32 bytes). `hwtype` values `"SW"`, `"V2"`, `"V3"`, `"V4"` are accepted;
/// anything else returns `ErrorKind::Unsupported`.
pub type V4Signer<'a> = dyn FnMut(&str, &[u8; 32]) -> Result<Vec<u8>> + 'a;

pub fn sign_v4_digest(
    digest: &[u8; 32],
    hwtype: &str,
    signer: &mut V4Signer<'_>,
) -> Result<[u8; 32]> {
    match hwtype {
        "SW" | "V2" | "V3" | "V4" => {}
        other => {
            return Err(Error::kind(
                format!("unsupported seccfg hwtype for V4 digest: {other}"),
                ErrorKind::Unsupported,
            ));
        }
    }
    let out = signer(hwtype, digest)?;
    if out.len() < 32 {
        return Err(Error::kind(
            format!("V4 signer returned {} bytes, need at least 32", out.len()),
            ErrorKind::Length,
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out[..32]);
    Ok(arr)
}

/// Pad `header (28) + enc_hash` with zeros to a 0x200 boundary and `partition_size`.
pub fn pad_seccfg_image(
    header: &[u8; 28],
    enc_hash: &[u8],
    partition_size: usize,
) -> Result<Vec<u8>> {
    if enc_hash.len() > 4096 {
        return Err(Error::kind("seccfg hash tail too large", ErrorKind::Length));
    }
    let mut out = Vec::with_capacity(header.len() + enc_hash.len());
    out.extend_from_slice(header);
    out.extend_from_slice(enc_hash);
    if partition_size != 0 && out.len() > partition_size {
        return Err(Error::kind(
            format!(
                "seccfg image {} bytes exceeds declared partition size {partition_size}",
                out.len()
            ),
            ErrorKind::Length,
        ));
    }
    while !out.len().is_multiple_of(0x200) {
        out.push(0);
    }
    if out.len() < partition_size {
        out.resize(partition_size, 0);
    }
    Ok(out)
}

/// Convenience: build a complete V4 seccfg image (header + 32-byte hash tail + padding).
pub fn build_v4_image(
    v4: &SecCfgV4,
    lockflag: &str,
    enc_hash: &[u8],
    partition_size: usize,
) -> Result<Vec<u8>> {
    if enc_hash.len() < 32 {
        return Err(Error::kind(
            "V4 enc_hash must be at least 32 bytes",
            ErrorKind::Length,
        ));
    }
    let header = build_v4_header(v4, lockflag)?;
    pad_seccfg_image(&header, &enc_hash[..32], partition_size)
}

/// Build a complete V3 image from a header and (already SEJ-encrypted) body.
pub fn build_v3_image(header: &SecCfgV3Header, encrypted: &[u8]) -> Result<Vec<u8>> {
    if encrypted.is_empty() {
        return Err(Error::kind(
            "seccfg V3 encrypted body is empty",
            ErrorKind::Length,
        ));
    }
    let new_size = 0x2Cusize
        .checked_add(encrypted.len())
        .and_then(|v| v.checked_add(4))
        .ok_or_else(|| Error::kind("seccfg V3 size overflow", ErrorKind::Length))?;
    if new_size > MAX_SECCFG_SIZE || new_size > u32::MAX as usize {
        return Err(Error::kind("seccfg V3 image too large", ErrorKind::Length));
    }
    let mut out = Vec::with_capacity(new_size + 0x200);
    out.extend_from_slice(&header.info_header);
    out.extend_from_slice(&header.magic.to_le_bytes());
    out.extend_from_slice(&header.seccfg_ver.to_le_bytes());
    out.extend_from_slice(&(new_size as u32).to_le_bytes());
    out.extend_from_slice(&header.seccfg_enc_offset.to_le_bytes());
    out.extend_from_slice(&header.seccfg_enc_len.to_le_bytes());
    out.push(header.sw_sec_lock_try);
    out.push(header.sw_sec_lock_done);
    out.extend_from_slice(&header.page_size.to_le_bytes());
    out.extend_from_slice(&header.page_count.to_le_bytes());
    out.extend_from_slice(encrypted);
    out.extend_from_slice(&header.endflag.to_le_bytes());
    while !out.len().is_multiple_of(0x200) {
        out.push(0);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v4(lock: u32, dm: u32) -> Vec<u8> {
        let mut img = vec![0u8; 0x200];
        img[0..4].copy_from_slice(&SECCFG_V4_MAGIC.to_le_bytes());
        img[4..8].copy_from_slice(&4u32.to_le_bytes());
        img[8..12].copy_from_slice(&0x3Cu32.to_le_bytes());
        img[12..16].copy_from_slice(&lock.to_le_bytes());
        img[16..20].copy_from_slice(&dm.to_le_bytes());
        img[20..24].copy_from_slice(&0u32.to_le_bytes());
        img[24..28].copy_from_slice(&SECCFG_ENDFLAG.to_le_bytes());
        let digest = sha256::digest(&img[..28]);
        img[0x1C..0x3C].copy_from_slice(&digest);
        img
    }

    struct MockSej {
        hw: &'static str,
        plain: Vec<u8>,
    }
    impl SejDecryptor for MockSej {
        fn decrypt(&mut self, hwtype: &str, ciphertext: &[u8]) -> Option<Vec<u8>> {
            if hwtype == self.hw && (ciphertext == b"ciphertext-v3" || ciphertext.len() == 32) {
                Some(self.plain.clone())
            } else {
                None
            }
        }
    }

    #[test]
    fn v4_parse_inspect_and_header_build() {
        let mut img = sample_v4(1, 0);
        let v4 = SecCfgV4::parse(&img).unwrap();
        assert_eq!(v4.lock_state, 1);
        assert_eq!(v4.hwtype, "V4");
        let info = inspect(&img).unwrap();
        assert_eq!(info.version, 4);
        assert_eq!(info.lock_state, LockState::Locked);
        assert_eq!(info.dm_verity_state, Some(0));
        assert_eq!(info.seccfg_size, 0x3C);
        // real Zyb seccfg samples look exactly like this (magic MMMM, ver 4, size 0x3C, endflag EEEE)

        let h = build_v4_header(&v4, "unlock").unwrap();
        assert_eq!(u32::from_le_bytes(h[12..16].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(h[16..20].try_into().unwrap()), 0);
        assert_eq!(&h[24..28], &SECCFG_ENDFLAG.to_le_bytes());
        assert!(build_v4_header(&v4, "lock").is_err());
        assert!(build_v4_header(&v4, "bogus").is_err());

        // signed image roundtrip
        let digest = v4_header_digest(&h);
        let mut signer = |hw: &str, d: &[u8; 32]| {
            let mut out = d.to_vec();
            out.extend_from_slice(&[0u8; 8]);
            let _ = hw;
            Ok(out)
        };
        let sig = sign_v4_digest(&digest, "SW", &mut signer).unwrap();
        assert_eq!(sig.len(), 32);
        let built = build_v4_image(&v4, "unlock", &sig, 0x1000).unwrap();
        assert_eq!(built.len(), 0x1000);
        let b4 = SecCfgV4::parse(&built).unwrap();
        assert_eq!(b4.lock_state, 3);
        assert_eq!(b4.seccfg_size, 0x3C);
        // SW detection through decryptor
        let mut mock = MockSej {
            hw: "SW",
            plain: digest.to_vec(),
        };
        let info_sw = inspect_with(&built, &mut mock).unwrap();
        assert_eq!(info_sw.hwtype, "SW");
        // invalid hwtype rejected
        let mut bad = |_: &str, _: &[u8; 32]| Ok(vec![0u8; 32]);
        assert_eq!(
            sign_v4_digest(&digest, "V9", &mut bad)
                .unwrap_err()
                .error_kind(),
            ErrorKind::Unsupported
        );
        // wrong size rejected
        let mut bad_img = img.clone();
        bad_img[8..12].copy_from_slice(&0x10u32.to_le_bytes());
        assert_eq!(
            SecCfgV4::parse(&bad_img).unwrap_err().error_kind(),
            ErrorKind::Length
        );
        img[0] = 0;
        assert!(SecCfgV4::parse(&img).is_err());
    }

    #[test]
    fn v3_header_plain_and_decryptor_flow() {
        let plain = build_v3_plain(
            &PlainMarker::Img.bytes(),
            &[
                ImgInfo::new("preloader", &[0x1000]).unwrap(),
                ImgInfo::new("boot", &[0x2000]).unwrap(),
                ImgInfo::new("system", &[0x3000]).unwrap(),
            ],
            0x1234,
            STATUS_COMPLETE,
            0x4444_4444,
            &[0xA5; 0x40],
        )
        .unwrap();
        assert_eq!(plain.len(), PLAIN_MIN_LEN + 0x40);
        let parsed = parse_plain(&plain).unwrap();
        assert_eq!(parsed.marker, PlainMarker::Img);
        assert_eq!(parsed.lock_state(), LockState::Unlocked);
        assert_eq!(parsed.siu_status, 0x1234);
        assert_eq!(
            parsed.non_empty_names(),
            vec!["preloader", "boot", "system"]
        );
        assert_eq!(parsed.ext, vec![0xA5; 0x40]);
        assert!(parsed.score >= 75, "score={}", parsed.score);
        assert_eq!(plain[..4], *b"IIII");

        // V3 image around the encrypted body
        let header = SecCfgV3Header::new(3, 0x0100_0000, 0x200, 0);
        let img = build_v3_image(&header, b"ciphertext-v3").unwrap();
        assert!(img.len().is_multiple_of(0x200));
        // parse without decryptor: header only, plain None
        let img_parsed = SecCfgImage::parse(&img).unwrap();
        assert_eq!(img_parsed.version(), 3);
        let info = inspect(&img).unwrap();
        assert_eq!(info.hwtype, "Unknown");
        assert!(info.imginfo.is_empty());
        assert_eq!(info.sw_sec_lock_try, Some(0));

        // parse with decryptor: picks SW candidate and fills structured info
        let mut mock = MockSej {
            hw: "SW",
            plain: plain.clone(),
        };
        let info = inspect_with(&img, &mut mock).unwrap();
        assert_eq!(info.hwtype, "SW");
        assert_eq!(info.lock_state, LockState::Unlocked);
        assert_eq!(info.siu_status, Some(0x1234));
        assert_eq!(info.status, Some(STATUS_COMPLETE));
        assert_eq!(info.imginfo.len(), 20);
        assert_eq!(info.imginfo[1].name, "preloader");
        assert_eq!(info.plain_score.unwrap(), parsed.score);
        assert!(!info.alt_layout);

        // best_plain picks the higher score among candidates
        let mut junk = vec![0u8; PLAIN_MIN_LEN];
        junk[..4].copy_from_slice(&[0, 0, 0, 0]);
        let picked =
            best_plain(vec![("V2".into(), junk), ("SW".into(), plain.clone())], 40).unwrap();
        assert_eq!(picked.0, "SW");

        // alternate 0x850 layout is parsed and marked
        let mut alt = vec![0xABu8; ALT_MARKER_OFFSET];
        alt.extend_from_slice(&plain);
        let ap = parse_plain(&alt).unwrap();
        assert_eq!(ap.marker_offset, ALT_MARKER_OFFSET);
        assert_eq!(ap.score, parsed.score.saturating_sub(10));

        // build_v3_plain rejects too many images; truncated plaintext rejected
        let too_many = vec![ImgInfo::new("x", &[]).unwrap(); 20];
        assert!(build_v3_plain(b"IIII", &too_many, 0, 0, 0, &[]).is_err());
        assert!(parse_plain(&[0xAB; 32]).is_err());
        // corrupt header/size/endflag rejected
        assert!(SecCfgV3Header::parse(&[0u8; 64]).is_err());
        let mut bad = img.clone();
        let endflag_off = 0x2C + b"ciphertext-v3".len();
        bad[endflag_off] ^= 0xFF;
        assert!(SecCfgV3Header::parse(&bad).is_err());
    }

    #[test]
    fn v3_header_constructors_and_with_payload() {
        let base = SecCfgV3Header::new(3, 0x0100_0000, 0x200, 7);
        assert_eq!(base.info_header, SECCFG_V3_INFO_HEADER);
        assert_eq!(base.magic, SECCFG_V3_MAGIC);
        assert_eq!(base.endflag, SECCFG_ENDFLAG);
        assert_eq!(base.seccfg_ver, 3);
        assert_eq!(base.seccfg_enc_offset, 0);
        assert_eq!(base.sw_sec_lock_try, 0);
        assert_eq!(base.sw_sec_lock_done, 0);
        assert_eq!(base.page_size, 0x200);
        assert_eq!(base.page_count, 7);
        assert_eq!(base.seccfg_size, 0);
        assert!(base.encrypted.is_empty());

        let first = build_v3_image(&base, b"ciphertext-v3").unwrap();
        let parsed = SecCfgV3Header::parse(&first).unwrap();
        assert_eq!(
            parsed.seccfg_size as usize,
            0x2C + b"ciphertext-v3".len() + 4
        );

        let next = parsed.with_payload(0x07F2_0000, vec![0x5A; 0x30]).unwrap();
        assert_eq!(next.seccfg_ver, parsed.seccfg_ver);
        assert_eq!(next.seccfg_enc_offset, parsed.seccfg_enc_offset);
        assert_eq!(next.sw_sec_lock_try, parsed.sw_sec_lock_try);
        assert_eq!(next.sw_sec_lock_done, parsed.sw_sec_lock_done);
        assert_eq!(next.page_size, parsed.page_size);
        assert_eq!(next.page_count, parsed.page_count);
        assert_eq!(next.seccfg_enc_len, 0x07F2_0000);
        assert_eq!(next.seccfg_size, 0x2C + 0x30 + 4);
        assert_eq!(next.encrypted, vec![0x5A; 0x30]);

        let rebuilt = build_v3_image(&next, &next.encrypted).unwrap();
        let again = SecCfgV3Header::parse(&rebuilt).unwrap();
        assert_eq!(again.seccfg_size, next.seccfg_size);
        assert_eq!(again.seccfg_enc_len, 0x07F2_0000);
        assert_eq!(again.page_count, 7);
        assert_eq!(again.encrypted, vec![0x5A; 0x30]);
        assert_eq!(
            parsed.with_payload(0, Vec::new()).unwrap_err().error_kind(),
            ErrorKind::Length
        );
    }
}
