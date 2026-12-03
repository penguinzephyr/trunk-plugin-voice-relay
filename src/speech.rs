//! Runtime speech for the radio link confirmation.

use blip25_vocoder::vocoder::{Rate, Vocoder};
use espeak_ng::{EspeakNg, Parameter};
use std::path::Path;

const SAMPLE_RATE: usize = 8_000;
const FRAME_SAMPLES: usize = 160;

pub struct LinkAnnouncer {
    tts: EspeakNg,
}

impl LinkAnnouncer {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| format!("create speech data directory {}: {e}", data_dir.display()))?;
        if !data_dir.join("en_dict").is_file() || !data_dir.join("phondata").is_file() {
            espeak_ng::install_bundled_language(data_dir, "en").map_err(|e| format!("install bundled English speech data: {e}"))?;
        }
        let mut tts = EspeakNg::with_data_dir("en", data_dir).map_err(|e| e.to_string())?;
        tts.set_parameter(Parameter::Rate, 115);
        Ok(Self { tts })
    }

    /// Synthesize a link confirmation and encode it as DMR's 49-bit AMBE+2 frames.
    pub fn linked(&mut self, talkgroup: u32, channel_name: Option<&str>) -> Result<Vec<[u8; 49]>, String> {
        let digits = talkgroup.to_string().chars().map(|d| d.to_string()).collect::<Vec<_>>().join(" ");
        let label = channel_name.filter(|name| !name.trim().is_empty()).unwrap_or(&digits);
        let text = format!("{label} now linked.");
        let (samples, rate) = self.tts.synth(&text).map_err(|e| e.to_string())?;
        let mut pcm = resample(&samples, rate as usize, SAMPLE_RATE);
        let padding = (FRAME_SAMPLES - pcm.len() % FRAME_SAMPLES) % FRAME_SAMPLES;
        pcm.extend(std::iter::repeat_n(0, padding));

        let mut encoder = Vocoder::new(Rate::HalfRate2450x2450);
        let mut frames = Vec::new();
        let (pcm_frames, _) = pcm.as_chunks::<FRAME_SAMPLES>();
        for samples in pcm_frames {
            let frame = encoder.encode_pcm(samples).map_err(|e| e.to_string())?;
            frames.push(info_bits(&frame)?);
        }
        for frame in encoder.flush_encode() {
            frames.push(info_bits(&frame)?);
        }
        Ok(frames)
    }
}

fn info_bits(frame: &[u8]) -> Result<[u8; 49], String> {
    if frame.len() != 7 {
        return Err(format!("AMBE+2 encoder returned {} bytes, expected 7", frame.len()));
    }
    Ok(std::array::from_fn(|i| (frame[i / 8] >> (7 - i % 8)) & 1))
}

fn resample(input: &[i16], input_rate: usize, output_rate: usize) -> Vec<i16> {
    if input.is_empty() || input_rate == 0 {
        return Vec::new();
    }
    let count = input.len() * output_rate / input_rate;
    let cutoff = 0.45 * output_rate as f64 / input_rate as f64;
    let radius = 16isize;
    (0..count)
        .map(|i| {
            let pos = i as f64 * input_rate as f64 / output_rate as f64;
            let center = pos.floor() as isize;
            let mut value = 0.0;
            let mut weight = 0.0;
            for offset in -radius..=radius {
                let sample = center + offset;
                if !(0..input.len() as isize).contains(&sample) {
                    continue;
                }
                let x = pos - sample as f64;
                let sinc = if x == 0.0 { 2.0 * cutoff } else { (2.0 * std::f64::consts::PI * cutoff * x).sin() / (std::f64::consts::PI * x) };
                let window = 0.5 + 0.5 * (std::f64::consts::PI * x / radius as f64).cos();
                let w = sinc * window;
                value += input[sample as usize] as f64 * w;
                weight += w;
            }
            (value / weight.max(f64::EPSILON)).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16
        })
        .collect()
}
