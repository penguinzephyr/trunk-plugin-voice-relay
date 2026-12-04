//! DMR AES-256 voice privacy, in the AMBE parameter bits before DMR FEC.

use aes::cipher::{BlockCipherEncrypt, Key, KeyInit};
use aes::{Aes256, Block};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const MAX_SUPERFRAMES: u32 = 8192;
// One maximum-length voice stream plus the three extra IV words it touches.
const MI_RESERVATION: u32 = MAX_SUPERFRAMES + 4;

#[derive(Clone)]
pub struct Aes256Settings {
    key: [u8; 32],
    pub key_id: u8,
    sequence: Arc<Mutex<MessageIndicatorSequence>>,
}

pub struct StreamCrypt {
    cipher: Aes256,
    pub key_id: u8,
    pub mi: u32,
    superframe: usize,
    word: u32,
}

struct MessageIndicatorSequence {
    path: PathBuf,
    next: u32,
    used_words: u64,
}

impl Aes256Settings {
    pub fn load(key: [u8; 32], key_id: u8, path: &Path) -> Result<Self, String> {
        let (next, used_words) = match fs::read(path) {
            Ok(bytes) if bytes.len() == 12 => (u32::from_be_bytes(bytes[..4].try_into().unwrap()), u64::from_be_bytes(bytes[4..].try_into().unwrap())),
            Ok(_) => return Err("AES message indicator state has an invalid length".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut seed = [0u8; 4];
                File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("get an AES message indicator seed: {e}"))?;
                (u32::from_be_bytes(seed).max(1), 0)
            }
            Err(e) => return Err(format!("read AES message indicator state: {e}")),
        };
        if next == 0 || used_words >= u32::MAX as u64 {
            return Err("AES message indicator state is exhausted or invalid; rotate the key".into());
        }
        Ok(Self { key, key_id, sequence: Arc::new(Mutex::new(MessageIndicatorSequence { path: path.to_path_buf(), next, used_words })) })
    }

    /// Reserve an entire maximum-length voice stream before returning its MI.
    /// The persisted next value prevents a restart from reusing any part of the
    /// previous stream's LFSR keystream.
    pub fn new_stream(&self) -> Result<StreamCrypt, String> {
        let mut sequence = self.sequence.lock().unwrap();
        let mi = sequence.next;
        if sequence.used_words + MI_RESERVATION as u64 >= u32::MAX as u64 {
            return Err("AES message indicator sequence exhausted; rotate the key".into());
        }
        let next = advance_mi(mi, MI_RESERVATION);
        if next == 0 || next == mi {
            return Err("AES message indicator sequence exhausted; rotate the key".into());
        }
        let parent = sequence.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| format!("create AES state directory: {e}"))?;
        let tmp = sequence.path.with_extension("tmp");
        let used_words = sequence.used_words + MI_RESERVATION as u64;
        let mut file = OpenOptions::new().create(true).truncate(true).write(true).open(&tmp).map_err(|e| format!("open AES state file: {e}"))?;
        file.write_all(&next.to_be_bytes())
            .and_then(|_| file.write_all(&used_words.to_be_bytes()))
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("save AES message indicator state: {e}"))?;
        drop(file);
        fs::rename(&tmp, &sequence.path).map_err(|e| format!("commit AES message indicator state: {e}"))?;
        if let Ok(dir) = File::open(parent) {
            dir.sync_all().map_err(|e| format!("sync AES state directory: {e}"))?;
        }
        sequence.next = next;
        sequence.used_words = used_words;
        let key = Key::<Aes256>::from(self.key);
        Ok(StreamCrypt { cipher: Aes256::new(&key), key_id: self.key_id, mi, superframe: 0, word: mi })
    }
}

/// Apply the RadioFoundry AES-256 OFB stream to 18 successive AMBE+2 frames.
pub fn encrypt_burst(crypt: &mut StreamCrypt, superframe: usize, burst: usize, frames: &mut [[u8; 49]; 3]) {
    while crypt.superframe < superframe {
        crypt.word = advance_word(crypt.word);
        crypt.superframe += 1;
    }
    let mut word = crypt.word;
    let mut iv = [0u8; 16];
    for part in iv.as_chunks_mut::<4>().0 {
        part.copy_from_slice(&word.to_be_bytes());
        word = advance_word(word);
    }

    let mut ofb = Block::from(iv);
    let mut stream = [0u8; 142]; // discard the first 16 bytes, then 18 × 7
    for chunk in stream.chunks_mut(16) {
        crypt.cipher.encrypt_block(&mut ofb);
        let n = chunk.len();
        chunk.copy_from_slice(&ofb[..n]);
    }
    for (i, frame) in frames.iter_mut().enumerate() {
        let frame_index = burst * 3 + i;
        for (bit, sample) in frame.iter_mut().enumerate() {
            let key_bit = 16 * 8 + frame_index * 7 * 8 + bit;
            *sample ^= (stream[key_bit / 8] >> (7 - key_bit % 8)) & 1;
        }
    }
}

pub fn pi_header(cc: u8, key_id: u8, mi: u32, dst: u32) -> [u8; 33] {
    use trunk_core::dmr::fec::{bptc196_encode, golay20_encode, unpack};

    let mut bytes = [0u8; 12];
    bytes[0] = 0x25; // AES-256
    bytes[1] = 0x10; // DMR Association feature set
    bytes[2] = key_id;
    bytes[3..7].copy_from_slice(&mi.to_be_bytes());
    bytes[7..10].copy_from_slice(&dst.to_be_bytes()[1..]);
    // The ETSI form inverts CRC-CCITT before applying the 0x6969 type mask;
    // this is equivalent to the non-inverted CRC used here XOR 0x9696.
    let crc = crc16_ccitt(&bytes[..10]) ^ 0x9696;
    bytes[10..12].copy_from_slice(&crc.to_be_bytes());
    let info: [u8; 96] = unpack(&bytes).try_into().unwrap();
    let encoded = bptc196_encode(&info);
    let st = golay20_encode((cc as u32 & 15) << 4) as u64;
    let mut bits = [0u8; 264];
    bits[..98].copy_from_slice(&encoded[..98]);
    put(&mut bits, 98, st >> 10, 10);
    put(&mut bits, 108, 0xDFF5_7D75_DF5D, 48);
    put(&mut bits, 156, st & 0x3FF, 10);
    bits[166..].copy_from_slice(&encoded[98..]);
    pack33(&bits)
}

fn lfsr_bit(word: u32) -> u32 {
    let bit = (word >> 31) ^ (word >> 21) ^ (word >> 1) ^ word;
    (word << 1) | (bit & 1)
}

fn advance_word(mut word: u32) -> u32 {
    for _ in 0..32 {
        word = lfsr_bit(word);
    }
    word
}

fn advance_mi(mut word: u32, words: u32) -> u32 {
    for _ in 0..words {
        word = advance_word(word);
    }
    word
}

fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in bytes {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

fn put(bits: &mut [u8; 264], at: usize, value: u64, count: usize) {
    for i in 0..count {
        bits[at + i] = (value >> (count - 1 - i) & 1) as u8;
    }
}

fn pack33(bits: &[u8; 264]) -> [u8; 33] {
    std::array::from_fn(|i| bits[i * 8..i * 8 + 8].iter().fold(0u8, |value, &bit| value << 1 | bit))
}
