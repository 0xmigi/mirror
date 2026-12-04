//! Mirror: a program that looks itself up.
//!
//! Call it and it logs
//!   code    the sha256 of its own deployed bytes, the same fingerprint
//!           solana-verify computes
//!   slot    the slot those bytes were deployed in
//!   source  the repository its upgrade authority's verification recipe names
//!   commit  the commit that recipe names
//!   tool    the solana-verify version that wrote the recipe
//!   authority  the key that may change the code, as hex
//! and returns the sha256 as return data. It holds no state and moves no money.
//!
//! It does not prove the repository builds to those bytes. A program cannot
//! build itself; that is the verifier's job.
//!
//! Accounts (both read-only):
//!   0  this program's ProgramData
//!   1  the recipe: otter-verify PDA ["otter_verify", upgrade authority, program id]

#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

#[cfg(not(feature = "no-entrypoint"))]
mod entry {
    use pinocchio::{default_allocator, nostd_panic_handler, program_entrypoint};
    program_entrypoint!(crate::process, 8);
    default_allocator!();
    nostd_panic_handler!();

    solana_security_txt::security_txt! {
        name: "Mirror",
        project_url: "https://github.com/0xmigi/mirror",
        contacts: "link:https://github.com/0xmigi/mirror/issues",
        policy: "https://github.com/0xmigi/mirror#readme",
        source_code: "https://github.com/0xmigi/mirror"
    }
}

/// BPFLoaderUpgradeab1e11111111111111111111111
const LOADER: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
/// the program that stores verification recipes
const OTTER_VERIFY: Address = Address::from_str_const("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");

/// ProgramData: tag (4) | deploy slot (8) | has authority (1) | authority (32) | code
const HEADER: usize = 45;
/// recipe: discriminator (8) | program (32) | signer (32) | version, url, commit as strings
const RECIPE_STRINGS: usize = 72;

/// Not this program's ProgramData.
const WRONG_PROGRAM_DATA: u32 = 1;
/// The upgrade authority is gone, so no recipe can be tied to it.
const NO_AUTHORITY: u32 = 2;
/// Not the recipe this program's upgrade authority uploaded.
const WRONG_RECIPE: u32 = 3;

pub fn process(program_id: &Address, accounts: &mut [AccountView], _data: &[u8]) -> ProgramResult {
    let [program_data, recipe, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };

    // the code this program is running, and who may change it
    let (expected, _) = Address::find_program_address(&[program_id.as_ref()], &LOADER);
    if program_data.address() != &expected || !program_data.owned_by(&LOADER) {
        return Err(ProgramError::Custom(WRONG_PROGRAM_DATA));
    }
    let bytes = program_data.try_borrow()?;
    if bytes.len() < HEADER || bytes[..4] != [3, 0, 0, 0] {
        return Err(ProgramError::Custom(WRONG_PROGRAM_DATA));
    }
    let hash = sha256(trim_zeros(&bytes[HEADER..]));
    log_hex(&hash);
    log_slot(&bytes[4..12]);

    // where the upgrade authority says that code came from
    if bytes[12] != 1 {
        return Err(ProgramError::Custom(NO_AUTHORITY));
    }
    let authority = &bytes[13..HEADER];
    let (expected, _) =
        Address::find_program_address(&[b"otter_verify", authority, program_id.as_ref()], &OTTER_VERIFY);
    if recipe.address() != &expected || !recipe.owned_by(&OTTER_VERIFY) {
        return Err(ProgramError::Custom(WRONG_RECIPE));
    }
    let recipe = recipe.try_borrow()?;
    let rest = recipe.get(RECIPE_STRINGS..).ok_or(ProgramError::Custom(WRONG_RECIPE))?;
    let (version, rest) = string(rest)?;
    let (url, rest) = string(rest)?;
    let (commit, _) = string(rest)?;
    log_pair(b"source ", url);
    log_pair(b"commit ", commit);
    log_pair(b"tool ", version);
    log_hex_line(b"authority ", authority);

    set_return(&hash);
    Ok(())
}

/// The account can be longer than the code; solana-verify hashes it without
/// the zeros at the end.
fn trim_zeros(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && b[end - 1] == 0 {
        end -= 1;
    }
    &b[..end]
}

/// A borsh string: length (4, little endian) then bytes. Returns it and what follows.
fn string(b: &[u8]) -> Result<(&[u8], &[u8]), ProgramError> {
    let bad = ProgramError::Custom(WRONG_RECIPE);
    let (len, rest) = b.split_at_checked(4).ok_or(bad)?;
    let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    rest.split_at_checked(len).ok_or(ProgramError::Custom(WRONG_RECIPE))
}

/// Log label + text on one line; text past the buffer is cut.
fn log_pair(label: &[u8], text: &[u8]) {
    let mut line = [0u8; 256];
    let n = text.len().min(line.len() - label.len());
    line[..label.len()].copy_from_slice(label);
    line[label.len()..label.len() + n].copy_from_slice(&text[..n]);
    log(&line[..label.len() + n]);
}

fn log_hex(hash: &[u8; 32]) {
    log_hex_line(b"code ", hash);
}

fn log_hex_line(label: &[u8], hash: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 64];
    for (i, b) in hash.iter().enumerate() {
        hex[i * 2] = DIGITS[(b >> 4) as usize];
        hex[i * 2 + 1] = DIGITS[(b & 15) as usize];
    }
    log_pair(label, &hex);
}

fn log_slot(le: &[u8]) {
    let mut n = le.iter().rev().fold(0u64, |n, b| n << 8 | *b as u64);
    let mut digits = [b'0'; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    log_pair(b"slot ", &digits[at..]);
}

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let parts: [&[u8]; 1] = [bytes];
    let mut out = [0u8; 32];
    unsafe { pinocchio::syscalls::sol_sha256(parts.as_ptr() as *const u8, 1, out.as_mut_ptr()) };
    out
}
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn log(line: &[u8]) {
    unsafe { pinocchio::syscalls::sol_log_(line.as_ptr(), line.len() as u64) };
}
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
fn set_return(bytes: &[u8]) {
    unsafe { pinocchio::syscalls::sol_set_return_data(bytes.as_ptr(), bytes.len() as u64) };
}

// off chain there are no syscalls; these only let the crate compile for the host
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn sha256(_: &[u8]) -> [u8; 32] {
    [0; 32]
}
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn log(_: &[u8]) {}
#[cfg(not(any(target_os = "solana", target_arch = "bpf")))]
fn set_return(_: &[u8]) {}
