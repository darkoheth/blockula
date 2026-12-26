//! # Sealed-bid auction: first-price, commit then reveal
//!
//! A seller opens an auction with a fixed deposit and two deadlines. Until `commit_end` bidders
//! commit a hash of their bid with the deposit attached, so no bid is public while bidding is
//! open. After `commit_end` and until `reveal_end` each bidder reveals the bid and salt behind
//! their commitment. After `reveal_end` anyone settles: the highest revealed bid wins, and a tie
//! goes to the bid revealed first. The seller receives the winning bid, the winner gets the rest
//! of their deposit back, every other bidder who revealed gets their whole deposit back, and a
//! bidder who never revealed forfeits their deposit to the seller. The seller can cancel an
//! auction nobody has bid on.
//!
//! Auctions are numbered from 1. Records stay after settlement so the views can still read them.
//!
//! **Commitments.** `BLAKE3("blockula/sealed-bid/v1" ‖ auction_id (8 LE) ‖ bidder (32) ‖
//! bid (8 LE) ‖ salt (32))`. The auction id and the bidder are in the preimage, so a commitment
//! copied from another bidder or another auction never opens. BLAKE3 is compiled in
//! (`abi::blake3`), so the module imports no protocol v3 host function.
//!
//! **Bids are capped by the deposit.** Every bidder attaches the same deposit, so the attached
//! value says nothing about the bid. A revealed bid must be `1..=deposit`.
//!
//! **Checks-effects-interactions.** `settle` writes the auction's settled status before it pays
//! anyone. A failed transfer aborts and rolls the whole frame back.
//!
//! **No stuck funds.** An auction with at least one bid can always be settled by anyone once
//! `reveal_end` has passed. An auction with no bids holds nothing and the seller can cancel it.
//!
//! **Payouts.** `pay` uses no opening flag, so the recipient must already have an account. A
//! bidder who committed, and a seller who opened the auction, both do.
//!
//! **Storage.**
//! - `b"n"` → `u64` LE: how many auctions have been opened (ids `1..=n`).
//! - `b"a" ‖ auction_id (8 BE)` → an auction record:
//!   `seller(32) ‖ deposit(8 LE) ‖ commit_end(8 LE) ‖ reveal_end(8 LE) ‖ created_at(8 LE) ‖
//!    bid_count(8 LE) ‖ revealed_count(8 LE) ‖ winning_bid(8 LE) ‖ winner(32) ‖ status(1) ‖
//!    title_len(2 LE) ‖ title`
//! - `b"b" ‖ auction_id (8 BE) ‖ bidder (32)` → `commitment(32) ‖ bid(8 LE) ‖ revealed(1)`
//! - `b"l" ‖ auction_id (8 BE) ‖ index (4 BE)` → `bidder(32)`, the bidder list `settle` walks.
//!
//! Auction ids are big-endian so a prefix scan of `b"a"` walks the auctions in id order.
//!
//! Inputs are Borsh for the interface's types: an address is its 32 bytes, a `u64` 8 bytes LE,
//! a `hash32` 32 bytes, a `text` a `u32` LE byte count then the UTF-8 bytes. The deposit of
//! `commit` is the call's value, in drops.
//!
//! Status: 0 open, 1 settled, 2 cancelled.
//!
//! | Method | Input | Who | Pays | Returns | Event | Aborts |
//! |---|---|---|---|---|---|---|
//! | `create` | title text(120) ‖ deposit 8 ‖ commit_end 8 ‖ reveal_end 8 | anyone: the seller | nothing | auction id, `u64` | `create`: id 8 ‖ seller 32 ‖ deposit 8 ‖ commit_end 8 ‖ reveal_end 8 (64) | 20 empty title, 21 title too long, 22 bad UTF-8, 23 no deposit, 24 bad deadlines, 40 overflow |
//! | `commit` (payable) | auction_id 8 ‖ commitment 32 | anyone but the seller | holds the deposit | | `commit`: id 8 ‖ bidder 32 (40) | 25 no auction, 26 not open, 27 commit phase over, 28 seller bids, 29 already committed, 30 auction full, 31 wrong deposit, 32 zero commitment |
//! | `reveal` | auction_id 8 ‖ bid 8 ‖ salt 32 | a bidder | nothing | | `reveal`: id 8 ‖ bidder 32 ‖ bid 8 (48) | 25, 26, 33 reveal not open, 34 no commitment, 35 already revealed, 36 bid out of range, 37 commitment mismatch |
//! | `settle` | auction_id 8 | anyone | seller, winner, revealed losers | | `settle`: id 8 ‖ winner 32 ‖ winning_bid 8 ‖ seller_paid 8 (56) | 25, 26, 38 reveal not over, 4 transfer, 3 corrupt record |
//! | `cancel` | auction_id 8 | the seller | nothing | | `cancel`: id 8 ‖ seller 32 (40) | 25, 26, 39 not the seller, 41 has bids |
//! | `auction_count` (view) | | | | `u64` | | |
//! | `get_auction` (view) | auction_id 8 | | | `bytes`: an auction record | | 25 |
//! | `get_bid` (view) | auction_id 8 ‖ bidder 32 | | | `bytes`: a bid record | | 34 |
//!
//! Every method also aborts 1 `BAD_INPUT` on an input that isn't its layout, and 2 `NOT_PAYABLE`
//! on value if it isn't `commit`. A `create` input longer than its longest valid one is taken
//! for an over-long title (21).
//! `get_auction` returns a Borsh `bytes` value: a `u32` LE count, then `auction_id 8 ‖` the
//! stored record with its title as `u32` LE count then bytes. `get_bid` returns `bytes` of
//! `auction_id 8 ‖ bidder 32 ‖ commitment 32 ‖ bid 8 ‖ revealed 1`.
//!
//! Titles are strangers' text. Clients show them as data.

#![no_std]

use abi::blake3::blake3;
use abi::{
    Address, abort, addr_at, block_height, caller, code, emit, get, get_u64, input, input_into,
    nonpayable, pay, put, ret, sys, u64_at, value,
};

// ---- Limits ----
const TITLE_MAX: usize = 120;
/// Most bidders one auction takes, so `settle` stays well inside a call's fuel.
const MAX_BIDDERS: u64 = 64;

const DOMAIN: &[u8] = b"blockula/sealed-bid/v1";

/// Fixed header of a stored auction: 32 + 7 × 8 + 32 + 1 = 121.
const AUCTION_HEAD: usize = 121;
const AUCTION_STORED_MAX: usize = AUCTION_HEAD + 2 + TITLE_MAX;
/// `create` input: 4 + title + deposit 8 + commit_end 8 + reveal_end 8.
const CREATE_INPUT_MAX: usize = 4 + TITLE_MAX + 24;
const BID: usize = 41;

const ZERO_HASH: [u8; 32] = [0u8; 32];

// ---- Status ----
const STATUS_OPEN: u8 = 0;
const STATUS_SETTLED: u8 = 1;
const STATUS_CANCELLED: u8 = 2;

// ---- Storage keys ----
const K_COUNT: &[u8] = b"n";

// ---- Abort codes (1-4 are reserved by abi::code) ----
const EMPTY_TITLE: u32 = 20;
const TITLE_TOO_LONG: u32 = 21;
const BAD_UTF8: u32 = 22;
const NO_DEPOSIT: u32 = 23;
const BAD_DEADLINES: u32 = 24;
const NO_AUCTION: u32 = 25;
const NOT_OPEN: u32 = 26;
const COMMIT_CLOSED: u32 = 27;
const SELLER_BIDS: u32 = 28;
const ALREADY_COMMITTED: u32 = 29;
const AUCTION_FULL: u32 = 30;
const WRONG_DEPOSIT: u32 = 31;
const ZERO_COMMITMENT: u32 = 32;
const REVEAL_CLOSED: u32 = 33;
const NO_BID: u32 = 34;
const ALREADY_REVEALED: u32 = 35;
const BID_RANGE: u32 = 36;
const BAD_REVEAL: u32 = 37;
const REVEAL_NOT_OVER: u32 = 38;
const NOT_SELLER: u32 = 39;
const OVERFLOW: u32 = 40;
const HAS_BIDS: u32 = 41;

fn auction_key(id: u64) -> [u8; 9] {
    let mut k = [b'a'; 9];
    k[1..].copy_from_slice(&id.to_be_bytes());
    k
}

fn bid_key(id: u64, bidder: &Address) -> [u8; 41] {
    let mut k = [b'b'; 41];
    k[1..9].copy_from_slice(&id.to_be_bytes());
    k[9..].copy_from_slice(bidder);
    k
}

fn list_key(id: u64, index: u64) -> [u8; 13] {
    let mut k = [b'l'; 13];
    k[1..9].copy_from_slice(&id.to_be_bytes());
    k[9..].copy_from_slice(&(index as u32).to_be_bytes());
    k
}

fn add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => abort(OVERFLOW, b"payout overflow"),
    }
}

fn push(out: &mut [u8], at: &mut usize, bytes: &[u8]) {
    out[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The commitment a bidder's reveal must open.
fn commitment(id: u64, bidder: &Address, bid: u64, salt: &[u8; 32]) -> [u8; 32] {
    let mut pre = [0u8; 102];
    let mut at = 0;
    push(&mut pre, &mut at, DOMAIN);
    push(&mut pre, &mut at, &id.to_le_bytes());
    push(&mut pre, &mut at, bidder);
    push(&mut pre, &mut at, &bid.to_le_bytes());
    push(&mut pre, &mut at, salt);
    debug_assert_eq!(at, DOMAIN.len() + 80);
    blake3(&pre[..at])
}

/// A stored auction.
struct Auction<'a> {
    seller: Address,
    deposit: u64,
    commit_end: u64,
    reveal_end: u64,
    created_at: u64,
    bid_count: u64,
    revealed_count: u64,
    winning_bid: u64,
    winner: Address,
    status: u8,
    title: &'a [u8],
}

fn load_auction(id: u64, buf: &mut [u8; AUCTION_STORED_MAX]) -> usize {
    if id == 0 {
        abort(NO_AUCTION, b"no such auction");
    }
    let key = auction_key(id);
    let n = unsafe {
        sys::storage_read_v1(
            key.as_ptr(),
            key.len(),
            buf.as_mut_ptr(),
            AUCTION_STORED_MAX,
        )
    };
    if n < 0 {
        abort(NO_AUCTION, b"no such auction");
    }
    let n = n as usize;
    if !(AUCTION_HEAD + 2..=AUCTION_STORED_MAX).contains(&n) {
        abort(code::BAD_STORED, b"corrupt auction record");
    }
    n
}

fn parse_auction(raw: &[u8]) -> Auction<'_> {
    let title_len = u16_at(raw, AUCTION_HEAD) as usize;
    if title_len > TITLE_MAX || AUCTION_HEAD + 2 + title_len != raw.len() {
        abort(code::BAD_STORED, b"corrupt auction title");
    }
    let bid_count = u64_at(raw, 64);
    let revealed_count = u64_at(raw, 72);
    if bid_count > MAX_BIDDERS || revealed_count > bid_count || raw[120] > STATUS_CANCELLED {
        abort(code::BAD_STORED, b"corrupt auction record");
    }
    Auction {
        seller: addr_at(raw, 0),
        deposit: u64_at(raw, 32),
        commit_end: u64_at(raw, 40),
        reveal_end: u64_at(raw, 48),
        created_at: u64_at(raw, 56),
        bid_count,
        revealed_count,
        winning_bid: u64_at(raw, 80),
        winner: addr_at(raw, 88),
        status: raw[120],
        title: &raw[AUCTION_HEAD + 2..],
    }
}

fn save_auction(id: u64, a: &Auction<'_>) {
    let mut out = [0u8; AUCTION_STORED_MAX];
    let mut at = 0;
    push(&mut out, &mut at, &a.seller);
    push(&mut out, &mut at, &a.deposit.to_le_bytes());
    push(&mut out, &mut at, &a.commit_end.to_le_bytes());
    push(&mut out, &mut at, &a.reveal_end.to_le_bytes());
    push(&mut out, &mut at, &a.created_at.to_le_bytes());
    push(&mut out, &mut at, &a.bid_count.to_le_bytes());
    push(&mut out, &mut at, &a.revealed_count.to_le_bytes());
    push(&mut out, &mut at, &a.winning_bid.to_le_bytes());
    push(&mut out, &mut at, &a.winner);
    push(&mut out, &mut at, &[a.status]);
    push(&mut out, &mut at, &(a.title.len() as u16).to_le_bytes());
    push(&mut out, &mut at, a.title);
    put(&auction_key(id), &out[..at]);
}

/// The auction `id`, which must still be open.
fn open_auction<'a>(id: u64, buf: &'a mut [u8; AUCTION_STORED_MAX]) -> Auction<'a> {
    let n = load_auction(id, buf);
    let a = parse_auction(&buf[..n]);
    if a.status != STATUS_OPEN {
        abort(NOT_OPEN, b"auction is settled or cancelled");
    }
    a
}

// ---- Call methods ----

#[unsafe(no_mangle)]
pub extern "C" fn bk_create() {
    nonpayable();
    let n = sys::input_len_v1() as usize;
    if n > CREATE_INPUT_MAX {
        abort(TITLE_TOO_LONG, b"title too long");
    }
    if n < 4 + 24 {
        abort(code::BAD_INPUT, b"create input length");
    }
    let mut buf = [core::mem::MaybeUninit::<u8>::uninit(); CREATE_INPUT_MAX];
    let inp = input_into(&mut buf);

    let title_len = u32_at(inp, 0) as usize;
    if title_len == 0 {
        abort(EMPTY_TITLE, b"empty title");
    }
    if title_len > TITLE_MAX {
        abort(TITLE_TOO_LONG, b"title too long");
    }
    if inp.len() != 4 + title_len + 24 {
        abort(code::BAD_INPUT, b"create input length");
    }
    let title = &inp[4..4 + title_len];
    if core::str::from_utf8(title).is_err() {
        abort(BAD_UTF8, b"invalid utf-8");
    }
    let at = 4 + title_len;
    let deposit = u64_at(inp, at);
    let commit_end = u64_at(inp, at + 8);
    let reveal_end = u64_at(inp, at + 16);

    if deposit == 0 {
        abort(NO_DEPOSIT, b"deposit must be > 0");
    }
    let now = block_height();
    if commit_end <= now || reveal_end <= commit_end {
        abort(BAD_DEADLINES, b"need now < commit_end < reveal_end");
    }

    let prev = get_u64(K_COUNT);
    let Some(id) = prev.checked_add(1) else {
        abort(OVERFLOW, b"auction id overflow");
    };
    let seller = caller();
    let a = Auction {
        seller,
        deposit,
        commit_end,
        reveal_end,
        created_at: now,
        bid_count: 0,
        revealed_count: 0,
        winning_bid: 0,
        winner: [0u8; 32],
        status: STATUS_OPEN,
        title,
    };
    save_auction(id, &a);
    put(K_COUNT, &id.to_le_bytes());

    let mut ev = [0u8; 64];
    let mut e = 0;
    push(&mut ev, &mut e, &id.to_le_bytes());
    push(&mut ev, &mut e, &seller);
    push(&mut ev, &mut e, &deposit.to_le_bytes());
    push(&mut ev, &mut e, &commit_end.to_le_bytes());
    push(&mut ev, &mut e, &reveal_end.to_le_bytes());
    emit(b"create", &ev);
    ret(&id.to_le_bytes());
}

#[unsafe(no_mangle)]
pub extern "C" fn bk_commit() {
    let inp = input::<40>();
    let id = u64_at(&inp, 0);
    let mut c = [0u8; 32];
    c.copy_from_slice(&inp[8..40]);

    let mut buf = [0u8; AUCTION_STORED_MAX];
    let mut a = open_auction(id, &mut buf);
    if block_height() > a.commit_end {
        abort(COMMIT_CLOSED, b"commit phase is over");
    }
    let bidder = caller();
    if bidder == a.seller {
        abort(SELLER_BIDS, b"the seller cannot bid");
    }
    if get::<BID>(&bid_key(id, &bidder)).is_some() {
        abort(ALREADY_COMMITTED, b"already committed");
    }
    if a.bid_count >= MAX_BIDDERS {
        abort(AUCTION_FULL, b"auction is full");
    }
    if value() != a.deposit {
        abort(WRONG_DEPOSIT, b"value must equal the deposit");
    }
    if c == ZERO_HASH {
        abort(ZERO_COMMITMENT, b"zero commitment");
    }

    let mut rec = [0u8; BID];
    rec[..32].copy_from_slice(&c);
    put(&bid_key(id, &bidder), &rec);
    put(&list_key(id, a.bid_count), &bidder);
    a.bid_count += 1;
    save_auction(id, &a);

    let mut ev = [0u8; 40];
    ev[..8].copy_from_slice(&id.to_le_bytes());
    ev[8..].copy_from_slice(&bidder);
    emit(b"commit", &ev);
}

#[unsafe(no_mangle)]
pub extern "C" fn bk_reveal() {
    nonpayable();
    let inp = input::<48>();
    let id = u64_at(&inp, 0);
    let bid = u64_at(&inp, 8);
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&inp[16..48]);

    let mut buf = [0u8; AUCTION_STORED_MAX];
    let mut a = open_auction(id, &mut buf);
    let now = block_height();
    if now <= a.commit_end || now > a.reveal_end {
        abort(REVEAL_CLOSED, b"not in the reveal phase");
    }
    let bidder = caller();
    let Some(mut rec) = get::<BID>(&bid_key(id, &bidder)) else {
        abort(NO_BID, b"no commitment from this bidder");
    };
    if rec[40] != 0 {
        abort(ALREADY_REVEALED, b"already revealed");
    }
    if bid == 0 || bid > a.deposit {
        abort(BID_RANGE, b"bid must be 1..=deposit");
    }
    if commitment(id, &bidder, bid, &salt) != rec[..32] {
        abort(BAD_REVEAL, b"bid and salt do not open the commitment");
    }

    rec[32..40].copy_from_slice(&bid.to_le_bytes());
    rec[40] = 1;
    put(&bid_key(id, &bidder), &rec);
    // Strictly greater: on a tie the bid revealed first keeps the lead.
    if bid > a.winning_bid {
        a.winning_bid = bid;
        a.winner = bidder;
    }
    a.revealed_count += 1;
    save_auction(id, &a);

    let mut ev = [0u8; 48];
    ev[..8].copy_from_slice(&id.to_le_bytes());
    ev[8..40].copy_from_slice(&bidder);
    ev[40..].copy_from_slice(&bid.to_le_bytes());
    emit(b"reveal", &ev);
}

#[unsafe(no_mangle)]
pub extern "C" fn bk_settle() {
    nonpayable();
    let id = u64::from_le_bytes(input::<8>());
    let mut buf = [0u8; AUCTION_STORED_MAX];
    let mut a = open_auction(id, &mut buf);
    if block_height() <= a.reveal_end {
        abort(REVEAL_NOT_OVER, b"reveal phase is not over");
    }

    // Effects first: the auction is settled before any FANG moves.
    a.status = STATUS_SETTLED;
    save_auction(id, &a);

    let has_winner = a.winner != [0u8; 32];
    let mut seller_paid = 0u64;
    for index in 0..a.bid_count {
        let Some(bidder) = get::<32>(&list_key(id, index)) else {
            abort(code::BAD_STORED, b"missing bidder");
        };
        let Some(rec) = get::<BID>(&bid_key(id, &bidder)) else {
            abort(code::BAD_STORED, b"missing bid");
        };
        let revealed = rec[40] != 0;
        if revealed && has_winner && bidder == a.winner {
            // The winner pays their bid; the rest of the deposit goes back.
            seller_paid = add(seller_paid, a.winning_bid);
            let change = a.deposit - a.winning_bid;
            if change > 0 {
                pay(&bidder, change, 0);
            }
        } else if revealed {
            pay(&bidder, a.deposit, 0);
        } else {
            // Never revealed: the deposit is forfeited to the seller.
            seller_paid = add(seller_paid, a.deposit);
        }
    }
    if seller_paid > 0 {
        pay(&a.seller, seller_paid, 0);
    }

    let mut ev = [0u8; 56];
    ev[..8].copy_from_slice(&id.to_le_bytes());
    ev[8..40].copy_from_slice(&a.winner);
    ev[40..48].copy_from_slice(&a.winning_bid.to_le_bytes());
    ev[48..].copy_from_slice(&seller_paid.to_le_bytes());
    emit(b"settle", &ev);
}

#[unsafe(no_mangle)]
pub extern "C" fn bk_cancel() {
    nonpayable();
    let id = u64::from_le_bytes(input::<8>());
    let mut buf = [0u8; AUCTION_STORED_MAX];
    let mut a = open_auction(id, &mut buf);
    if caller() != a.seller {
        abort(NOT_SELLER, b"not the seller");
    }
    if a.bid_count != 0 {
        abort(HAS_BIDS, b"auction has bids");
    }
    a.status = STATUS_CANCELLED;
    save_auction(id, &a);

    let mut ev = [0u8; 40];
    ev[..8].copy_from_slice(&id.to_le_bytes());
    ev[8..].copy_from_slice(&a.seller);
    emit(b"cancel", &ev);
}

// ---- View methods ----

#[unsafe(no_mangle)]
pub extern "C" fn bk_auction_count() {
    nonpayable();
    input::<0>();
    ret(&get_u64(K_COUNT).to_le_bytes());
}

#[unsafe(no_mangle)]
pub extern "C" fn bk_get_auction() {
    nonpayable();
    let id = u64::from_le_bytes(input::<8>());
    let mut buf = [0u8; AUCTION_STORED_MAX];
    let n = load_auction(id, &mut buf);
    let a = parse_auction(&buf[..n]);

    let mut out = [0u8; 4 + 8 + AUCTION_HEAD + 4 + TITLE_MAX];
    let mut at = 4;
    push(&mut out, &mut at, &id.to_le_bytes());
    push(&mut out, &mut at, &buf[..AUCTION_HEAD]);
    push(&mut out, &mut at, &(a.title.len() as u32).to_le_bytes());
    push(&mut out, &mut at, a.title);
    let payload = (at - 4) as u32;
    out[..4].copy_from_slice(&payload.to_le_bytes());
    ret(&out[..at]);
}

#[unsafe(no_mangle)]
pub extern "C" fn bk_get_bid() {
    nonpayable();
    let inp = input::<40>();
    let id = u64_at(&inp, 0);
    let bidder = addr_at(&inp, 8);
    let Some(rec) = get::<BID>(&bid_key(id, &bidder)) else {
        abort(NO_BID, b"no commitment from this bidder");
    };
    let mut out = [0u8; 4 + 8 + 32 + BID];
    out[..4].copy_from_slice(&((8 + 32 + BID) as u32).to_le_bytes());
    out[4..12].copy_from_slice(&id.to_le_bytes());
    out[12..44].copy_from_slice(&bidder);
    out[44..].copy_from_slice(&rec);
    ret(&out);
}
