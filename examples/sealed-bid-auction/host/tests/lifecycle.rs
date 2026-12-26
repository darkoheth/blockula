//! The sealed-bid auction (`examples/sealed-bid-auction`) held to its crate's doc on the real
//! host (`exec::execute` over `MemHost`), on every engine: the lifecycle (create, commit, reveal,
//! settle, cancel), authorization, phases and deadlines, input checks, commitments (including
//! that the compiled-in BLAKE3 matches the reference crate), and that the program's FANG balance
//! equals the deposits of auctions that are still open.
//!
//! Two deployments: [`AuctionHouse::new`] declares each method's kind and payability from
//! `interface.iface`, as a chain does; [`AuctionHouse::raw`] leaves every method a payable
//! `Call` (`MemHost`'s default), so the guest's own guards are what refuse.

use std::path::Path;

use blockula_vm::config::MAX_RETURN;
use blockula_vm::engine::{Address, EngineKind, TrapKind};
use blockula_vm::exec::{Call, Event, FailCode, Receipt, TxLimits, execute};
use blockula_vm::host::MethodKind;
use blockula_vm::interface::{decode, encode};
use blockula_vm::meter::SCHEDULE_V0;
use blockula_vm::testing::{MemHost, addr};

#[path = "../../abi/src/blake3.rs"]
mod guest_blake3;

const FANG: u64 = 1_000_000_000;
const HOUSE: &str = "sealed_bid_auction";
/// Enough for an auction record, a bid and a bidder-list entry.
const STORAGE: u64 = FANG;
const ZERO: Address = [0u8; 32];
const DOMAIN: &[u8] = b"blockula/sealed-bid/v1";

const STATUS_OPEN: u8 = 0;
const STATUS_SETTLED: u8 = 1;
const STATUS_CANCELLED: u8 = 2;

// The guest's abort codes (its crate's doc).
const BAD_INPUT: u32 = 1;
const NOT_PAYABLE: u32 = 2;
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
const HAS_BIDS: u32 = 41;

fn example_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn wasm_bytes() -> Vec<u8> {
    let path = example_root().join("target/wasm32v1-none/release/sealed_bid_auction.wasm");
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e} (run `cargo build --release --locked --target wasm32v1-none` in examples/sealed-bid-auction)",
            path.display()
        )
    })
}

fn le(n: u64) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

fn text(s: &[u8]) -> Vec<u8> {
    [&(s.len() as u32).to_le_bytes()[..], s].concat()
}

fn create_input(title: &[u8], deposit: u64, commit_end: u64, reveal_end: u64) -> Vec<u8> {
    [text(title), le(deposit), le(commit_end), le(reveal_end)].concat()
}

/// The commitment, from the reference BLAKE3 crate.
fn commit_hash(id: u64, who: &str, bid: u64, salt: u8) -> [u8; 32] {
    let pre = [DOMAIN, &le(id), &addr(who), &le(bid), &[salt; 32]].concat();
    *blake3::hash(&pre).as_bytes()
}

fn commit_input(id: u64, c: [u8; 32]) -> Vec<u8> {
    [&le(id)[..], &c].concat()
}

fn reveal_input(id: u64, bid: u64, salt: u8) -> Vec<u8> {
    [&le(id)[..], &le(bid), &[salt; 32]].concat()
}

fn bid_input(id: u64, who: &str) -> Vec<u8> {
    [&le(id)[..], &addr(who)].concat()
}

fn on_program_thread<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn_scoped(s, f)
            .unwrap()
            .join()
            .unwrap()
    })
}

fn abort_code(r: &Receipt) -> Option<u32> {
    match &r.fail {
        Some(FailCode::Aborted { program, code, .. }) => {
            assert_eq!(*program, addr(HOUSE));
            Some(*code)
        }
        _ => None,
    }
}

fn trap(r: &Receipt) -> Option<TrapKind> {
    match &r.fail {
        Some(FailCode::Trapped { kind, .. }) => Some(*kind),
        _ => None,
    }
}

fn delta(r: &Receipt, who: &str) -> i128 {
    r.diff
        .balances
        .iter()
        .find(|(a, _)| *a == addr(who))
        .map_or(0, |(_, d)| *d)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Auction {
    id: u64,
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
    title: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Bid {
    commitment: [u8; 32],
    bid: u64,
    revealed: bool,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }
    fn addr(&mut self) -> Address {
        self.take(32).try_into().unwrap()
    }
    fn bytes(data: &'a [u8]) -> Reader<'a> {
        let mut r = Reader(data);
        assert_eq!(
            r.u32() as usize,
            r.0.len(),
            "the bytes count covers the rest exactly"
        );
        r
    }
}

struct AuctionHouse {
    host: MemHost,
    declared: bool,
    /// Deposits the program should still hold, per open auction.
    held: Vec<(u64, u64)>,
}

impl AuctionHouse {
    fn create_host(declared: bool) -> AuctionHouse {
        let mut host = MemHost::new();
        host.height = 100;
        host.deploy(addr(HOUSE), &wasm_bytes());
        if declared {
            let bytes = std::fs::read(example_root().join("interface.iface")).unwrap();
            let interface = decode(&bytes).unwrap();
            for m in &interface.methods {
                host.set_method(addr(HOUSE), &m.name, m.kind, m.payable);
            }
        }
        for who in ["alice", "bob", "carol", "dave", "erin", "stranger"] {
            host.fund(addr(who), 1_000 * FANG);
        }
        AuctionHouse {
            host,
            declared,
            held: Vec::new(),
        }
    }

    fn new() -> AuctionHouse {
        AuctionHouse::create_host(true)
    }

    fn raw() -> AuctionHouse {
        AuctionHouse::create_host(false)
    }

    fn kind(&self, method: &str) -> MethodKind {
        if !self.declared {
            return MethodKind::Call;
        }
        match method {
            "auction_count" | "get_auction" | "get_bid" => MethodKind::View,
            _ => MethodKind::Call,
        }
    }

    fn tx(&mut self, signer: &str, method: &str, input: Vec<u8>, value: u64) -> Receipt {
        let kind = self.kind(method);
        self.run(signer, method, input, value, kind, STORAGE)
    }

    fn run(
        &mut self,
        signer: &str,
        method: &str,
        input: Vec<u8>,
        value: u64,
        kind: MethodKind,
        storage_limit: u64,
    ) -> Receipt {
        self.host.height += 1;
        let call = self.host.bind(Call {
            program: addr(HOUSE),
            version_digest: [0; 32],
            method: method.into(),
            input,
            value,
            kind,
        });
        let declared = [addr(HOUSE)];
        let limits = TxLimits {
            fuel_limit: 10_000_000,
            storage_limit,
        };
        let h = &self.host;
        let receipts: Vec<Receipt> = EngineKind::ALL
            .iter()
            .map(|&engine| {
                on_program_thread(|| {
                    let (engine, _) = h.engine_for(engine, &SCHEDULE_V0, &declared).unwrap();
                    execute(
                        engine.as_ref(),
                        h,
                        addr(signer),
                        std::slice::from_ref(&call),
                        &MemHost::any_version(&declared),
                        limits,
                        &SCHEDULE_V0,
                    )
                    .unwrap()
                })
            })
            .collect();
        for r in &receipts[1..] {
            assert_eq!(
                Receipt {
                    fuel_used: receipts[0].fuel_used,
                    ..r.clone()
                },
                receipts[0],
                "the engines disagree on {method}"
            );
        }
        let r = receipts[0].clone();
        let before = self.host.total();
        if r.ok() {
            self.host.apply(&r.diff);
        } else {
            assert!(
                r.diff.balances.is_empty() && r.diff.storage.is_empty() && r.events.is_empty(),
                "a failed {method} changes nothing"
            );
        }
        assert_eq!(self.host.total(), before, "FANG is conserved by {method}");
        assert!(
            r.diff.opened.is_empty() && r.diff.burned == 0,
            "{method} opens no account"
        );
        if r.ok() {
            self.note(method, &call.input, value);
        }
        self.assert_held();
        r
    }

    /// Tracks deposits held by open auctions from successful calls.
    fn note(&mut self, method: &str, input: &[u8], value: u64) {
        let id_of = |input: &[u8]| u64::from_le_bytes(input[..8].try_into().unwrap());
        match method {
            "commit" => {
                let id = id_of(input);
                match self.held.iter_mut().find(|(a, _)| *a == id) {
                    Some((_, h)) => *h += value,
                    None => self.held.push((id, value)),
                }
            }
            "settle" => {
                let id = id_of(input);
                self.held.retain(|(a, _)| *a != id);
            }
            _ => {}
        }
    }

    fn expect_abort(&mut self, signer: &str, method: &str, input: Vec<u8>, value: u64, code: u32) {
        let r = self.tx(signer, method, input, value);
        assert_eq!(
            abort_code(&r),
            Some(code),
            "{method} by {signer}: {:?}",
            r.fail
        );
    }

    fn view(&mut self, method: &str, input: Vec<u8>) -> Vec<u8> {
        let r = self.tx("stranger", method, input, 0);
        assert!(r.ok(), "{method}: {:?}", r.fail);
        assert!(
            r.diff.storage.is_empty() && r.diff.balances.is_empty() && r.events.is_empty(),
            "{method} is read-only"
        );
        assert_eq!(r.returns.len(), 1);
        assert!(r.returns[0].len() <= MAX_RETURN);
        r.returns[0].clone()
    }

    fn auction_count(&mut self) -> u64 {
        u64::from_le_bytes(self.view("auction_count", vec![]).try_into().unwrap())
    }

    fn get_auction(&mut self, id: u64) -> Auction {
        let data = self.view("get_auction", le(id));
        let mut r = Reader::bytes(&data);
        let a = Auction {
            id: r.u64(),
            seller: r.addr(),
            deposit: r.u64(),
            commit_end: r.u64(),
            reveal_end: r.u64(),
            created_at: r.u64(),
            bid_count: r.u64(),
            revealed_count: r.u64(),
            winning_bid: r.u64(),
            winner: r.addr(),
            status: r.u8(),
            title: {
                let n = r.u32() as usize;
                let t = r.take(n).to_vec();
                std::str::from_utf8(&t).expect("title is UTF-8");
                t
            },
        };
        assert!(r.0.is_empty(), "nothing after the auction");
        a
    }

    fn get_bid(&mut self, id: u64, who: &str) -> Bid {
        let data = self.view("get_bid", bid_input(id, who));
        let mut r = Reader::bytes(&data);
        assert_eq!(r.u64(), id);
        assert_eq!(r.addr(), addr(who));
        let b = Bid {
            commitment: r.take(32).try_into().unwrap(),
            bid: r.u64(),
            revealed: r.u8() == 1,
        };
        assert!(r.0.is_empty());
        b
    }

    fn program_balance(&self) -> u64 {
        self.host.balances.get(&addr(HOUSE)).copied().unwrap_or(0)
    }

    fn assert_held(&self) {
        let held: u64 = self.held.iter().map(|(_, h)| *h).sum();
        assert_eq!(
            self.program_balance(),
            held,
            "the program holds exactly the deposits of open auctions"
        );
    }

    fn balance(&self, who: &str) -> u64 {
        self.host.balances[&addr(who)]
    }

    /// Opens an auction as alice: deposit, commit window of 10 blocks, reveal window of 10 more.
    fn open(&mut self, deposit: u64) -> (u64, u64, u64) {
        let commit_end = self.host.height + 11;
        let reveal_end = commit_end + 10;
        let r = self.tx(
            "alice",
            "create",
            create_input(b"A painting", deposit, commit_end, reveal_end),
            0,
        );
        assert!(r.ok(), "create: {:?}", r.fail);
        let id = u64::from_le_bytes(r.returns[0].clone().try_into().unwrap());
        (id, commit_end, reveal_end)
    }

    fn commit(&mut self, who: &str, id: u64, bid: u64, salt: u8, deposit: u64) {
        let r = self.tx(
            who,
            "commit",
            commit_input(id, commit_hash(id, who, bid, salt)),
            deposit,
        );
        assert!(r.ok(), "commit by {who}: {:?}", r.fail);
    }

    fn reveal(&mut self, who: &str, id: u64, bid: u64, salt: u8) {
        let r = self.tx(who, "reveal", reveal_input(id, bid, salt), 0);
        assert!(r.ok(), "reveal by {who}: {:?}", r.fail);
    }

    fn advance_to(&mut self, h: u64) {
        assert!(self.host.height < h);
        self.host.height = h - 1;
    }
}

// --- interface ---

#[test]
fn interface_json_encodes_to_the_committed_interface_and_matches_the_exports() {
    let json = std::fs::read_to_string(example_root().join("interface.json")).unwrap();
    // Method names, in file order: each method object starts with its "name".
    let names: Vec<String> = json
        .split("\"name\": \"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().to_string())
        .collect();
    let method_names = [
        "auction_count",
        "cancel",
        "commit",
        "create",
        "get_auction",
        "get_bid",
        "reveal",
        "settle",
    ];
    for m in method_names {
        assert!(names.iter().any(|n| n == m), "{m} is in interface.json");
    }
    let top: Vec<String> = method_names.iter().map(|s| s.to_string()).collect();
    let mut sorted = top.clone();
    sorted.sort();
    assert_eq!(top, sorted, "method names are strictly ascending");
    assert!(json.contains("\"format\": 1"));

    let bytes = std::fs::read(example_root().join("interface.iface")).unwrap();
    let interface = decode(&bytes).expect("interface.iface decodes");
    assert_eq!(encode(&interface).unwrap(), bytes, "canonical encoding");
    let declared: Vec<String> = interface.methods.iter().map(|m| m.name.clone()).collect();
    assert_eq!(declared, top);
    for m in &interface.methods {
        let view = matches!(m.name.as_str(), "auction_count" | "get_auction" | "get_bid");
        assert_eq!(m.kind == MethodKind::View, view, "{}", m.name);
        assert_eq!(m.payable, m.name == "commit", "{}", m.name);
    }

    // What upload checks: the module passes validation, and its exports match the interface.
    let mut host = MemHost::new();
    host.deploy(addr(HOUSE), &wasm_bytes());
    let exports = blockula_vm::validate::validate_at(&wasm_bytes(), 2)
        .expect("the module passes upload validation on protocol v2")
        .exports;
    blockula_vm::interface::check_exports(&interface, &exports).expect("exports match methods");
}

#[test]
fn compiled_in_blake3_matches_the_reference_crate() {
    for len in [0usize, 1, 55, 63, 64, 65, 102, 127, 128, 1024] {
        let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        assert_eq!(
            guest_blake3::blake3(&data),
            *blake3::hash(&data).as_bytes(),
            "length {len}"
        );
    }
}

// --- lifecycle ---

#[test]
fn highest_revealed_bid_wins_and_everyone_is_paid_out() {
    let mut h = AuctionHouse::new();
    let deposit = 10 * FANG;
    let (id, commit_end, reveal_end) = h.open(deposit);
    assert_eq!(id, 1);
    assert_eq!(h.auction_count(), 1);
    let a = h.get_auction(id);
    assert_eq!(
        (
            a.seller,
            a.deposit,
            a.commit_end,
            a.reveal_end,
            a.status,
            a.bid_count
        ),
        (
            addr("alice"),
            deposit,
            commit_end,
            reveal_end,
            STATUS_OPEN,
            0
        )
    );
    assert_eq!(a.title, b"A painting");

    h.commit("bob", id, 3 * FANG, 1, deposit);
    h.commit("carol", id, 7 * FANG, 2, deposit);
    h.commit("dave", id, 5 * FANG, 3, deposit);
    h.commit("erin", id, 9 * FANG, 4, deposit); // never reveals
    let b = h.get_bid(id, "carol");
    assert_eq!(b.commitment, commit_hash(id, "carol", 7 * FANG, 2));
    assert_eq!(
        (b.bid, b.revealed),
        (0, false),
        "a bid stays hidden until revealed"
    );
    assert_eq!(h.get_auction(id).bid_count, 4);
    assert_eq!(h.program_balance(), 4 * deposit);

    h.advance_to(commit_end + 1);
    h.reveal("bob", id, 3 * FANG, 1);
    h.reveal("carol", id, 7 * FANG, 2);
    h.reveal("dave", id, 5 * FANG, 3);
    let a = h.get_auction(id);
    assert_eq!(
        (a.winner, a.winning_bid, a.revealed_count),
        (addr("carol"), 7 * FANG, 3)
    );
    assert_eq!(h.get_bid(id, "carol").bid, 7 * FANG);

    h.advance_to(reveal_end + 1);
    let (alice, bob, carol, dave, erin) = (
        h.balance("alice"),
        h.balance("bob"),
        h.balance("carol"),
        h.balance("dave"),
        h.balance("erin"),
    );
    let r = h.tx("stranger", "settle", le(id), 0);
    assert!(r.ok(), "settle: {:?}", r.fail);
    let seller_paid = 7 * FANG + deposit; // winning bid + erin's forfeited deposit
    assert_eq!(
        r.events,
        vec![Event {
            program: addr(HOUSE),
            name: "settle".into(),
            data: [&le(id)[..], &addr("carol"), &le(7 * FANG), &le(seller_paid)].concat(),
        }]
    );
    assert_eq!(h.balance("alice") - alice, seller_paid);
    assert_eq!(h.balance("bob") - bob, deposit);
    assert_eq!(h.balance("carol") - carol, deposit - 7 * FANG);
    assert_eq!(h.balance("dave") - dave, deposit);
    assert_eq!(
        h.balance("erin"),
        erin,
        "a bidder who never revealed forfeits the deposit"
    );
    assert_eq!(delta(&r, HOUSE), -i128::from(4 * deposit));
    assert_eq!(h.program_balance(), 0);
    assert_eq!(h.get_auction(id).status, STATUS_SETTLED);

    h.expect_abort("stranger", "settle", le(id), 0, NOT_OPEN);
}

#[test]
fn a_tie_goes_to_the_bid_revealed_first() {
    let mut h = AuctionHouse::new();
    let deposit = 10 * FANG;
    let (id, commit_end, reveal_end) = h.open(deposit);
    h.commit("bob", id, 6 * FANG, 1, deposit);
    h.commit("carol", id, 6 * FANG, 2, deposit);
    h.advance_to(commit_end + 1);
    h.reveal("carol", id, 6 * FANG, 2);
    h.reveal("bob", id, 6 * FANG, 1);
    assert_eq!(h.get_auction(id).winner, addr("carol"));
    h.advance_to(reveal_end + 1);
    assert!(h.tx("bob", "settle", le(id), 0).ok());
}

#[test]
fn nobody_reveals_so_every_deposit_goes_to_the_seller() {
    let mut h = AuctionHouse::new();
    let deposit = 4 * FANG;
    let (id, _, reveal_end) = h.open(deposit);
    h.commit("bob", id, FANG, 1, deposit);
    h.commit("carol", id, 2 * FANG, 2, deposit);
    h.advance_to(reveal_end + 1);
    let alice = h.balance("alice");
    let r = h.tx("alice", "settle", le(id), 0);
    assert!(r.ok(), "{:?}", r.fail);
    assert_eq!(h.balance("alice") - alice, 2 * deposit);
    assert_eq!(h.get_auction(id).winner, ZERO);
    assert_eq!(h.program_balance(), 0);
}

#[test]
fn a_winner_who_bids_the_whole_deposit_gets_no_change() {
    let mut h = AuctionHouse::new();
    let deposit = 4 * FANG;
    let (id, commit_end, reveal_end) = h.open(deposit);
    h.commit("bob", id, deposit, 1, deposit);
    h.advance_to(commit_end + 1);
    h.reveal("bob", id, deposit, 1);
    h.advance_to(reveal_end + 1);
    let (alice, bob) = (h.balance("alice"), h.balance("bob"));
    assert!(h.tx("carol", "settle", le(id), 0).ok());
    assert_eq!(h.balance("alice") - alice, deposit);
    assert_eq!(h.balance("bob"), bob);
}

#[test]
fn the_seller_cancels_only_an_auction_without_bids() {
    let mut h = AuctionHouse::new();
    let (id, _, _) = h.open(5 * FANG);
    h.expect_abort("bob", "cancel", le(id), 0, NOT_SELLER);
    let r = h.tx("alice", "cancel", le(id), 0);
    assert!(r.ok(), "{:?}", r.fail);
    assert_eq!(h.get_auction(id).status, STATUS_CANCELLED);
    h.expect_abort("alice", "cancel", le(id), 0, NOT_OPEN);
    h.expect_abort(
        "bob",
        "commit",
        commit_input(id, commit_hash(id, "bob", FANG, 1)),
        5 * FANG,
        NOT_OPEN,
    );

    let (id2, _, _) = h.open(5 * FANG);
    h.commit("bob", id2, FANG, 1, 5 * FANG);
    h.expect_abort("alice", "cancel", le(id2), 0, HAS_BIDS);
}

// --- phases, authorization, inputs ---

#[test]
fn create_checks_its_inputs() {
    let mut h = AuctionHouse::new();
    let now = h.host.height + 1;
    h.expect_abort(
        "alice",
        "create",
        create_input(b"", FANG, now + 5, now + 9),
        0,
        EMPTY_TITLE,
    );
    h.expect_abort(
        "alice",
        "create",
        create_input(&[b'x'; 121], FANG, now + 5, now + 9),
        0,
        TITLE_TOO_LONG,
    );
    h.expect_abort(
        "alice",
        "create",
        create_input(&[0xff, 0xfe], FANG, now + 5, now + 9),
        0,
        BAD_UTF8,
    );
    h.expect_abort(
        "alice",
        "create",
        create_input(b"t", 0, now + 5, now + 9),
        0,
        NO_DEPOSIT,
    );
    h.expect_abort(
        "alice",
        "create",
        create_input(b"t", FANG, now, now + 9),
        0,
        BAD_DEADLINES,
    );
    h.expect_abort(
        "alice",
        "create",
        create_input(b"t", FANG, now + 5, now + 5),
        0,
        BAD_DEADLINES,
    );
    h.expect_abort("alice", "create", vec![1, 2, 3], 0, BAD_INPUT);
    let mut trailing = create_input(b"t", FANG, now + 5, now + 9);
    trailing.push(0);
    h.expect_abort("alice", "create", trailing, 0, BAD_INPUT);
    // A full-length title is fine.
    let now = h.host.height + 1;
    let r = h.tx(
        "alice",
        "create",
        create_input(&[b'x'; 120], FANG, now + 5, now + 9),
        0,
    );
    assert!(r.ok(), "{:?}", r.fail);
    assert_eq!(h.get_auction(1).title.len(), 120);
}

#[test]
fn commits_are_checked() {
    let mut h = AuctionHouse::new();
    let deposit = 5 * FANG;
    let (id, commit_end, _) = h.open(deposit);
    let c = commit_hash(id, "bob", FANG, 1);
    h.expect_abort("bob", "commit", commit_input(9, c), deposit, NO_AUCTION);
    h.expect_abort("bob", "commit", commit_input(0, c), deposit, NO_AUCTION);
    h.expect_abort(
        "alice",
        "commit",
        commit_input(id, commit_hash(id, "alice", FANG, 1)),
        deposit,
        SELLER_BIDS,
    );
    h.expect_abort(
        "bob",
        "commit",
        commit_input(id, c),
        deposit - 1,
        WRONG_DEPOSIT,
    );
    h.expect_abort(
        "bob",
        "commit",
        commit_input(id, c),
        deposit + 1,
        WRONG_DEPOSIT,
    );
    h.expect_abort("bob", "commit", commit_input(id, c), 0, WRONG_DEPOSIT);
    h.expect_abort(
        "bob",
        "commit",
        commit_input(id, [0; 32]),
        deposit,
        ZERO_COMMITMENT,
    );
    h.expect_abort("bob", "commit", le(id), deposit, BAD_INPUT);
    h.commit("bob", id, FANG, 1, deposit);
    h.expect_abort(
        "bob",
        "commit",
        commit_input(id, c),
        deposit,
        ALREADY_COMMITTED,
    );

    h.advance_to(commit_end + 1);
    h.expect_abort(
        "carol",
        "commit",
        commit_input(id, commit_hash(id, "carol", FANG, 1)),
        deposit,
        COMMIT_CLOSED,
    );
}

#[test]
fn an_auction_takes_at_most_64_bidders() {
    let mut h = AuctionHouse::new();
    let deposit = FANG;
    let commit_end = h.host.height + 200;
    let reveal_end = commit_end + 10;
    let r = h.tx(
        "alice",
        "create",
        create_input(b"big", deposit, commit_end, reveal_end),
        0,
    );
    let id = u64::from_le_bytes(r.returns[0].clone().try_into().unwrap());
    let mut names = Vec::new();
    for i in 0..65 {
        let who = format!("bidder{i}");
        h.host.fund(addr(&who), 10 * FANG);
        names.push(who);
    }
    for who in &names[..64] {
        h.commit(who, id, FANG, 1, deposit);
    }
    let last = names[64].clone();
    h.expect_abort(
        &last,
        "commit",
        commit_input(id, commit_hash(id, &last, FANG, 1)),
        deposit,
        AUCTION_FULL,
    );
    h.advance_to(reveal_end + 1);
    let alice = h.balance("alice");
    assert!(h.tx("stranger", "settle", le(id), 0).ok());
    assert_eq!(h.balance("alice") - alice, 64 * deposit);
}

#[test]
fn reveals_are_checked() {
    let mut h = AuctionHouse::new();
    let deposit = 5 * FANG;
    let (id, commit_end, reveal_end) = h.open(deposit);
    h.commit("bob", id, 2 * FANG, 1, deposit);
    h.commit("carol", id, 3 * FANG, 2, deposit);

    // Not during the commit phase.
    h.expect_abort(
        "bob",
        "reveal",
        reveal_input(id, 2 * FANG, 1),
        0,
        REVEAL_CLOSED,
    );
    h.advance_to(commit_end + 1);
    h.expect_abort("dave", "reveal", reveal_input(id, FANG, 1), 0, NO_BID);
    h.expect_abort("bob", "reveal", reveal_input(id, 0, 1), 0, BID_RANGE);
    h.expect_abort(
        "bob",
        "reveal",
        reveal_input(id, deposit + 1, 1),
        0,
        BID_RANGE,
    );
    h.expect_abort(
        "bob",
        "reveal",
        reveal_input(id, 2 * FANG, 9),
        0,
        BAD_REVEAL,
    );
    h.expect_abort(
        "bob",
        "reveal",
        reveal_input(id, 3 * FANG, 1),
        0,
        BAD_REVEAL,
    );
    // Carol cannot open bob's commitment with bob's bid and salt: the bidder is in the preimage.
    h.expect_abort(
        "carol",
        "reveal",
        reveal_input(id, 2 * FANG, 1),
        0,
        BAD_REVEAL,
    );
    h.expect_abort("bob", "reveal", le(id), 0, BAD_INPUT);
    h.reveal("bob", id, 2 * FANG, 1);
    h.expect_abort(
        "bob",
        "reveal",
        reveal_input(id, 2 * FANG, 1),
        0,
        ALREADY_REVEALED,
    );

    h.advance_to(reveal_end + 1);
    h.expect_abort(
        "carol",
        "reveal",
        reveal_input(id, 3 * FANG, 2),
        0,
        REVEAL_CLOSED,
    );
}

#[test]
fn a_commitment_does_not_carry_over_to_another_auction() {
    let mut h = AuctionHouse::new();
    let deposit = 5 * FANG;
    let (a, _, _) = h.open(deposit);
    let (b, commit_end, _) = h.open(deposit);
    h.commit("bob", a, 2 * FANG, 1, deposit);
    // Same bidder, bid and salt, but the commitment was made for auction a.
    let r = h.tx(
        "bob",
        "commit",
        commit_input(b, commit_hash(a, "bob", 2 * FANG, 1)),
        deposit,
    );
    assert!(r.ok());
    h.advance_to(commit_end + 1);
    h.expect_abort("bob", "reveal", reveal_input(b, 2 * FANG, 1), 0, BAD_REVEAL);
}

#[test]
fn settle_waits_for_the_reveal_phase_to_end() {
    let mut h = AuctionHouse::new();
    let (id, commit_end, reveal_end) = h.open(5 * FANG);
    h.commit("bob", id, FANG, 1, 5 * FANG);
    h.expect_abort("alice", "settle", le(id), 0, REVEAL_NOT_OVER);
    h.advance_to(commit_end + 1);
    h.reveal("bob", id, FANG, 1);
    h.advance_to(reveal_end);
    h.expect_abort("alice", "settle", le(id), 0, REVEAL_NOT_OVER);
    h.advance_to(reveal_end + 1);
    assert!(h.tx("alice", "settle", le(id), 0).ok());
    h.expect_abort("alice", "settle", le(77), 0, NO_AUCTION);
    h.expect_abort("alice", "settle", vec![1], 0, BAD_INPUT);
}

#[test]
fn views_report_missing_records() {
    let mut h = AuctionHouse::new();
    h.expect_abort("stranger", "get_auction", le(1), 0, NO_AUCTION);
    let (id, _, _) = h.open(FANG);
    h.expect_abort("stranger", "get_bid", bid_input(id, "bob"), 0, NO_BID);
}

#[test]
fn value_on_a_nonpayable_method_is_refused() {
    let mut h = AuctionHouse::new();
    let (id, _, _) = h.open(FANG);
    let r = h.tx("alice", "cancel", le(id), 1);
    assert_eq!(trap(&r), Some(TrapKind::NotPayable));

    let mut raw = AuctionHouse::raw();
    let (id, _, _) = raw.open(FANG);
    raw.expect_abort("alice", "cancel", le(id), 1, NOT_PAYABLE);
    raw.expect_abort("stranger", "auction_count", vec![], 1, NOT_PAYABLE);
    raw.expect_abort("alice", "settle", le(id), 1, NOT_PAYABLE);
}

#[test]
fn views_cannot_be_called_as_transactions_under_the_interface() {
    let mut h = AuctionHouse::new();
    let r = h.run(
        "alice",
        "auction_count",
        vec![],
        0,
        MethodKind::Call,
        STORAGE,
    );
    assert_eq!(trap(&r), Some(TrapKind::NotCallable));
    let r = h.run("alice", "get_auction", le(1), 0, MethodKind::Call, STORAGE);
    assert_eq!(trap(&r), Some(TrapKind::NotCallable));
}

#[test]
fn a_write_without_a_storage_limit_traps_and_changes_nothing() {
    let mut h = AuctionHouse::new();
    let now = h.host.height + 1;
    let r = h.run(
        "alice",
        "create",
        create_input(b"t", FANG, now + 5, now + 9),
        0,
        MethodKind::Call,
        0,
    );
    assert_eq!(trap(&r), Some(TrapKind::StorageLimit));
    assert_eq!(h.auction_count(), 0);
}

#[test]
fn several_auctions_keep_the_balance_equal_to_open_deposits() {
    let mut h = AuctionHouse::new();
    let (a, commit_end, reveal_end) = h.open(10 * FANG);
    let (b, _, _) = h.open(2 * FANG);
    h.commit("bob", a, 4 * FANG, 1, 10 * FANG);
    h.commit("carol", a, 6 * FANG, 2, 10 * FANG);
    h.commit("dave", b, FANG, 3, 2 * FANG);
    assert_eq!(h.program_balance(), 22 * FANG);
    h.advance_to(commit_end + 1);
    h.reveal("carol", a, 6 * FANG, 2);
    h.advance_to(reveal_end + 1);
    assert!(h.tx("erin", "settle", le(a), 0).ok());
    assert_eq!(h.program_balance(), 2 * FANG, "auction b is still open");
    assert!(h.tx("erin", "settle", le(b), 0).ok());
    assert_eq!(h.program_balance(), 0);
    assert_eq!(h.auction_count(), 2);
}
