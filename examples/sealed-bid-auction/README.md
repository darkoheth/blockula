# Sealed-bid auction

A first-price sealed-bid auction program. Bids stay hidden while bidding is open: each bidder commits a hash, and reveals the bid only after bidding closes. The highest revealed bid wins.

The source is [`src/lib.rs`](src/lib.rs). The interface is [`interface.json`](interface.json). This folder is the whole example: program, ABI bindings, tests, and this note.

## Lifecycle

1. The seller calls `create` with a title, a fixed `deposit`, `commit_end` and `reveal_end`. Auctions are numbered from 1.
2. Until `commit_end`, a bidder calls `commit` with `BLAKE3("blockula/sealed-bid/v1" ‖ auction_id ‖ bidder ‖ bid ‖ salt)` and attaches exactly the deposit. The seller cannot bid, and each bidder commits once. An auction takes at most 64 bidders.
3. After `commit_end` and until `reveal_end`, each bidder calls `reveal` with the bid and the 32-byte salt. The bid must be from 1 drop up to the deposit. Every bidder attaches the same deposit, so the attached amount says nothing about the bid.
4. After `reveal_end`, anyone calls `settle`:
   - the highest revealed bid wins; a tie goes to the bid revealed first;
   - the seller receives the winning bid, and the winner gets the rest of their deposit back;
   - every other bidder who revealed gets their whole deposit back;
   - a bidder who never revealed forfeits their deposit to the seller.
5. The seller can `cancel` an auction nobody has bid on.

`settle` writes the settled status before it pays anyone. A failed transfer aborts and rolls the call back. Every payout recipient has already sent a transaction (a bidder committed, the seller created), so each already has an account.

The commitment includes the auction id and the bidder, so a copied commitment never opens for another bidder or another auction. BLAKE3 is compiled into the program, as in the blackjack guest, so the module imports no protocol v3 host function and uploads on today's chains.

Views: `auction_count`, `get_auction` (auction id) and `get_bid` (auction id, bidder). Before a reveal, `get_bid` shows the commitment and a bid of 0.

## Build

From this folder, with the `wasm32v1-none` target installed (`rustup target add wasm32v1-none`):

```bash
cargo build --release --locked --target wasm32v1-none
```

That writes `target/wasm32v1-none/release/sealed_bid_auction.wasm`.

## Test

Build the module first, then run the lifecycle and security tests:

```bash
cargo build --release --locked --target wasm32v1-none
cargo test --release --locked -p sealed-bid-auction-host
```

The suite runs the built module on Blockula's in-memory host, on both engines: the happy path, ties, forfeits, cancel, phases and deadlines, authorization, input checks, copied commitments, a full auction, the interface and its exports, the compiled-in BLAKE3 against the `blake3` crate, and that the program's FANG balance equals the deposits of auctions still open.

## Deploy

On a chain with programs on (`blockula dev --programs`, or a chain made with `--programs`):

```bash
blockula program upload examples/sealed-bid-auction/target/wasm32v1-none/release/sealed_bid_auction.wasm \
  --interface examples/sealed-bid-auction/interface.json
blockula program create <wasm hash> <interface hash>
```

`upload` prints the `create` command. `create` prints the program's address.

`commit` is the only payable method. Amounts are FANG strings, and `--value` is in FANG. A write needs a `storage_limit` that covers the new records:

```bash
# title, deposit (drops), commit_end, reveal_end. Encode with the SDK, or pass hex.
blockula program call <program address> create --storage-limit 1 --input <hex>
# auction id (8 LE bytes), commitment (32 bytes); the deposit here is "5" FANG
blockula program call <program address> commit --value 5 --storage-limit 1 --input <hex>
# auction id, bid (drops, 8 LE bytes), salt (32 bytes)
blockula program call <program address> reveal --storage-limit 1 --input <hex>
blockula program call <program address> settle --storage-limit 1 --input <auction id as 8 LE bytes in hex>
blockula program view <program address> get_auction --input <auction id as 8 LE bytes in hex>
```

Keep the salt secret until you reveal, and keep a copy: without it the bid cannot be revealed, and the deposit is forfeited.

A program is named by its `boo1…` address. Titles are text from whoever wrote them: show them as data.
