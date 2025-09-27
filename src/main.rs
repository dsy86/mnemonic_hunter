use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bip39::{Language, Mnemonic};
use clap::Parser;
use crossbeam_channel::{Receiver, Sender, unbounded};
use ethers_core::types::Address;
use ethers_signers::{MnemonicBuilder, Signer, coins_bip39::English};
use rand::rngs::OsRng;
use rand::{RngCore, SeedableRng};
use rand_xoshiro::Xoshiro256PlusPlus;

const TARGET_PATH: &str = "m/44'/60'/0'/0/0";
const ADDRESS_LENGTH: usize = 20;

#[derive(Parser, Debug)]
#[command(
    author,
    version,
    about = "Brute-force Ethereum mnemonics with vanity address filter."
)]
struct Args {
    /// Number of worker threads (defaults to logical CPU count)
    #[arg(long, value_name = "N")]
    threads: Option<usize>,

    /// Output file for mnemonic + address matches
    #[arg(long, value_name = "PATH", default_value = "matches.txt")]
    output: PathBuf,

    /// Hex prefix (without 0x) that the derived address must start with
    #[arg(long, value_name = "HEX", default_value = "0000")]
    prefix: String,

    /// Hex suffix (without 0x) that the derived address must end with
    #[arg(long, value_name = "HEX", default_value = "0000")]
    suffix: String,
}

enum Message {
    Found(MatchResult),
    Shutdown,
}

struct MatchResult {
    mnemonic: String,
    address: Address,
    elapsed: Duration,
}

fn main() -> Result<()> {
    let Args {
        threads,
        output,
        prefix,
        suffix,
    } = Args::parse();

    let prefix_pattern = Arc::<[u8]>::from(parse_hex_pattern(&prefix, "prefix")?);
    let suffix_pattern = Arc::<[u8]>::from(parse_hex_pattern(&suffix, "suffix")?);

    let thread_count = threads
        .filter(|&n| n > 0)
        .unwrap_or_else(|| available_parallelism());

    println!(
        "Starting mnemonic hunter with {} worker threads. Output -> {} | prefix 0x{} | suffix 0x{}",
        thread_count,
        output.display(),
        prefix,
        suffix
    );

    let start = Instant::now();
    let running = Arc::new(AtomicBool::new(true));
    let (tx, rx) = unbounded();

    let attempts = Arc::new(
        (0..thread_count)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>(),
    );

    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&output)
        .with_context(|| format!("failed to open {}", output.display()))?;

    let writer_handle = spawn_writer(rx, log_file);
    let status_handle = spawn_status_monitor(running.clone(), attempts.clone());
    install_ctrlc_handler(&running, tx.clone());

    let mut workers = Vec::with_capacity(thread_count);
    for worker_id in 0..thread_count {
        let running = running.clone();
        let tx = tx.clone();
        let attempts = attempts.clone();
        let prefix = prefix_pattern.clone();
        let suffix = suffix_pattern.clone();
        workers.push(thread::spawn(move || {
            worker_loop(worker_id, running, tx, start, attempts, prefix, suffix)
        }));
    }

    drop(tx); // drop extra sender in main thread

    for handle in workers {
        if let Err(err) = handle.join() {
            eprintln!("worker thread panicked: {:?}", err);
        }
    }

    running.store(false, Ordering::SeqCst);

    if let Err(err) = writer_handle.join() {
        eprintln!("writer thread panicked: {:?}", err);
    }

    if let Err(err) = status_handle.join() {
        eprintln!("status thread panicked: {:?}", err);
    }

    Ok(())
}

fn available_parallelism() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

fn install_ctrlc_handler(running: &Arc<AtomicBool>, tx: Sender<Message>) {
    let running_flag = running.clone();
    if let Err(err) = ctrlc::set_handler(move || {
        if running_flag
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            println!("\nCtrl+C received. Shutting down workers...");
            let _ = tx.send(Message::Shutdown);
        }
    }) {
        eprintln!("failed to install Ctrl+C handler: {err:?}");
    }
}

fn spawn_writer(rx: Receiver<Message>, file: std::fs::File) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut file = file;
        while let Ok(msg) = rx.recv() {
            match msg {
                Message::Found(result) => {
                    let address_str = format!("{:#x}", result.address);
                    if let Err(err) = writeln!(file, "{} {}", result.mnemonic, address_str) {
                        eprintln!("failed to write match to file: {err:?}");
                    }
                    if let Err(err) = file.flush() {
                        eprintln!("failed to flush log file: {err:?}");
                    }
                    println!(
                        "Match found -> {} (elapsed {:.3}s)",
                        address_str,
                        result.elapsed.as_secs_f64()
                    );
                }
                Message::Shutdown => break,
            }
        }
    })
}

fn spawn_status_monitor(
    running: Arc<AtomicBool>,
    attempts: Arc<Vec<AtomicU64>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut stdout = io::stdout();
        while running.load(Ordering::Relaxed) {
            let display = format_attempts(&attempts);
            print!("\r{}", display);
            let _ = stdout.flush();
            thread::sleep(Duration::from_secs(1));
        }

        let display = format_attempts(&attempts);
        print!("\r{}\n", display);
        let _ = stdout.flush();
    })
}

fn format_attempts(attempts: &[AtomicU64]) -> String {
    attempts
        .iter()
        .enumerate()
        .map(|(idx, counter)| format!("thread{}:{}", idx, counter.load(Ordering::Relaxed)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn worker_loop(
    worker_id: usize,
    running: Arc<AtomicBool>,
    tx: Sender<Message>,
    start: Instant,
    attempts: Arc<Vec<AtomicU64>>,
    prefix: Arc<[u8]>,
    suffix: Arc<[u8]>,
) {
    let mut entropy = [0u8; 16];
    let mut rng = Xoshiro256PlusPlus::from_rng(OsRng).expect("failed to seed worker RNG");
    let counter = &attempts[worker_id];
    let prefix_bytes = prefix.as_ref();
    let suffix_bytes = suffix.as_ref();

    loop {
        if !running.load(Ordering::Relaxed) {
            break;
        }

        rng.fill_bytes(&mut entropy);
        counter.fetch_add(1, Ordering::Relaxed);

        let mnemonic = match Mnemonic::from_entropy_in(Language::English, &entropy) {
            Ok(m) => m,
            Err(err) => {
                eprintln!("worker {worker_id}: failed to build mnemonic: {err}");
                continue;
            }
        };

        let phrase = mnemonic.to_string();

        let builder = MnemonicBuilder::<English>::default().phrase(phrase.as_str());
        let builder = match builder.derivation_path(TARGET_PATH) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("worker {worker_id}: failed to set derivation path for mnemonic: {err}");
                continue;
            }
        };

        let wallet = match builder.build() {
            Ok(w) => w,
            Err(err) => {
                eprintln!("worker {worker_id}: failed to derive wallet: {err}");
                continue;
            }
        };

        let address = wallet.address();
        if matches_target(&address, prefix_bytes, suffix_bytes) {
            counter.store(0, Ordering::Relaxed);
            let result = MatchResult {
                mnemonic: phrase,
                address,
                elapsed: start.elapsed(),
            };

            if tx.send(Message::Found(result)).is_err() {
                break;
            }
        }
    }
}

fn matches_target(address: &Address, prefix: &[u8], suffix: &[u8]) -> bool {
    let bytes = address.as_bytes();
    if prefix.len() > bytes.len() || suffix.len() > bytes.len() {
        return false;
    }

    bytes.starts_with(prefix) && bytes.ends_with(suffix)
}

fn parse_hex_pattern(input: &str, name: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    if hex.is_empty() {
        return Ok(Vec::new());
    }

    if hex.len() % 2 != 0 {
        bail!("{} pattern length must be even so it can match whole bytes", name);
    }

    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for idx in (0..hex.len()).step_by(2) {
        let chunk = &hex[idx..idx + 2];
        let value = u8::from_str_radix(chunk, 16)
            .with_context(|| format!("{} contains an invalid hex chunk '{}'", name, chunk))?;
        bytes.push(value);
    }

    if bytes.len() > ADDRESS_LENGTH {
        bail!("{} pattern cannot exceed {} bytes", name, ADDRESS_LENGTH);
    }

    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_matching_address() {
        let prefix = vec![0x00, 0x00];
        let suffix = vec![0x00, 0x00];
        let mut raw = [0u8; 20];
        raw[5] = 0x12;
        raw[10] = 0x34;
        let addr = Address::from_slice(&raw);
        assert!(matches_target(&addr, &prefix, &suffix));

        let mut raw_fail = raw;
        raw_fail[0] = 0x01;
        let addr_fail = Address::from_slice(&raw_fail);
        assert!(!matches_target(&addr_fail, &prefix, &suffix));
    }

    #[test]
    fn detects_custom_prefix_suffix() {
        let prefix = vec![0x12, 0x34];
        let suffix = vec![0xAB, 0xCD, 0xEF, 0x01];
        let mut raw = [0u8; 20];
        raw[..2].copy_from_slice(&prefix);
        let suffix_start = raw.len() - suffix.len();
        raw[suffix_start..].copy_from_slice(&suffix);
        let addr = Address::from_slice(&raw);
        assert!(matches_target(&addr, &prefix, &suffix));

        let mut raw_fail = raw;
        raw_fail[19] = 0x00;
        let addr_fail = Address::from_slice(&raw_fail);
        assert!(!matches_target(&addr_fail, &prefix, &suffix));
    }
}
