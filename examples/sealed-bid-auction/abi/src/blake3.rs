//! BLAKE3 for inputs of one chunk (at most 1,024 bytes), compiled into the program.
//!
//! Protocol v2 has no hash host function, so the commitment hash is computed here, as the
//! `blackjack` guest does (`node/vm/guests/bj-core`): written out from the specification, no
//! dependency, no allocation. The module imports no protocol v3 function and uploads on today's
//! chains. The host tests hold it to the `blake3` crate.

// ---------------------------------------------------------------------------------- BLAKE3

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const PERMUTATION: [u8; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const ROOT: u32 = 8;
/// The longest input [`blake3`] takes: one chunk.
pub const MAX_HASH_INPUT: usize = 1024;

/// Which message word each round's sixteen inputs are: row `r` is the permutation applied `r`
/// times. A table, so a round reads its words in place instead of shuffling the block.
const SCHEDULE: [[u8; 16]; 7] = {
    let mut rows = [[0u8; 16]; 7];
    let mut i = 0;
    while i < 16 {
        rows[0][i] = i as u8;
        i += 1;
    }
    let mut r = 1;
    while r < 7 {
        let mut j = 0;
        while j < 16 {
            rows[r][j] = rows[r - 1][PERMUTATION[j] as usize];
            j += 1;
        }
        r += 1;
    }
    rows
};

/// The quarter-round, on four of the state's words by name: the sixteen words are locals, never
/// an array in memory (a memory load costs the program several times a local's read).
macro_rules! g {
    ($a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $y:expr) => {
        $a = $a.wrapping_add($b).wrapping_add($x);
        $d = ($d ^ $a).rotate_right(16);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_right(12);
        $a = $a.wrapping_add($b).wrapping_add($y);
        $d = ($d ^ $a).rotate_right(8);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_right(7);
    };
}

/// BLAKE3's compression function for a block of the one chunk this module hashes (its counter is
/// 0): the new chaining value.
fn compress(cv: &[u32; 8], block: &[u8; 64], len: u32, flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        m[i] = u32::from_le_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
        i += 1;
    }
    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
    ] = *cv;
    let [mut v8, mut v9, mut v10, mut v11] = [IV[0], IV[1], IV[2], IV[3]];
    let [mut v12, mut v13, mut v14, mut v15] = [0u32, 0, len, flags];
    let mut round = 0;
    while round < 7 {
        let s = &SCHEDULE[round];
        // `& 15`: every entry is below 16, and the mask lets the compiler see it.
        let w = |i: usize| m[(s[i] & 15) as usize];
        g!(v0, v4, v8, v12, w(0), w(1));
        g!(v1, v5, v9, v13, w(2), w(3));
        g!(v2, v6, v10, v14, w(4), w(5));
        g!(v3, v7, v11, v15, w(6), w(7));
        g!(v0, v5, v10, v15, w(8), w(9));
        g!(v1, v6, v11, v12, w(10), w(11));
        g!(v2, v7, v8, v13, w(12), w(13));
        g!(v3, v4, v9, v14, w(14), w(15));
        round += 1;
    }
    [
        v0 ^ v8,
        v1 ^ v9,
        v2 ^ v10,
        v3 ^ v11,
        v4 ^ v12,
        v5 ^ v13,
        v6 ^ v14,
        v7 ^ v15,
    ]
}

/// The BLAKE3 hash of `data`, which must be at most [`MAX_HASH_INPUT`] bytes (one chunk). Panics
/// on anything longer: every input this crate hashes is 32, 73 or 87 bytes.
pub fn blake3(data: &[u8]) -> [u8; 32] {
    assert!(data.len() <= MAX_HASH_INPUT);
    let mut cv = IV;
    let mut at = 0;
    let mut flags = CHUNK_START;
    loop {
        let rest = data.len() - at;
        let take = if rest > 64 { 64 } else { rest };
        let mut block = [0u8; 64];
        block[..take].copy_from_slice(&data[at..at + take]);
        at += take;
        if at == data.len() {
            cv = compress(&cv, &block, take as u32, flags | CHUNK_END | ROOT);
            break;
        }
        cv = compress(&cv, &block, 64, flags);
        flags = 0;
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        out[4 * i..4 * i + 4].copy_from_slice(&cv[i].to_le_bytes());
        i += 1;
    }
    out
}
