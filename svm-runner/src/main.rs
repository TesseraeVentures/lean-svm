use {
    litesvm::LiteSVM,
    sha2::{Digest, Sha256},
    solana_account::Account,
    solana_address::{address, Address},
    solana_clock::Clock,
    solana_instruction::{account_meta::AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::Message,
    solana_signer::Signer,
    solana_transaction::Transaction,
    std::path::PathBuf,
};

mod private_spend_fixture;
mod shielded_pool_fixture;

const SPL_TOKEN_ID: Address = address!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const SPL_TOKEN_2022_ID: Address = address!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
const SYSTEM_PROGRAM_ID: Address = address!("11111111111111111111111111111111");

/// Enforce strict shipping sBPF v3 ELF64 header invariants (SIMD-0178 + SIMD-0189 + SIMD-0377 + SIMD-0500):
/// `e_machine == EM_BPF (247)`, `e_entry == 0x100000000`, `e_flags == 3 (SBPFVersion::V3)`,
/// `e_phnum ∈ 1..=2`, and every PHDR is `PT_LOAD (1)` (zero `PT_DYNAMIC`, zero relocations).
fn assert_sbpf_v3_elf(name: &str, elf: &[u8]) {
    assert!(elf.len() >= 64, "{name}: ELF truncated (< 64 bytes)");
    assert_eq!(&elf[0..4], b"\x7fELF", "{name}: bad ELF magic");
    assert_eq!(elf[4], 2, "{name}: must be ELFCLASS64");
    assert_eq!(elf[5], 1, "{name}: must be ELFDATA2LSB");
    assert_eq!(u16::from_le_bytes(elf[16..18].try_into().unwrap()), 3, "{name}: must be ET_DYN");
    assert_eq!(u16::from_le_bytes(elf[18..20].try_into().unwrap()), 247, "{name}: must be EM_BPF (247)");
    assert_eq!(u64::from_le_bytes(elf[24..32].try_into().unwrap()), 0x1_0000_0000, "{name}: e_entry must be MM_BYTECODE_START (0x100000000)");
    assert_eq!(u64::from_le_bytes(elf[32..40].try_into().unwrap()), 64, "{name}: e_phoff must be 64");
    assert_eq!(u32::from_le_bytes(elf[48..52].try_into().unwrap()), 3, "{name}: e_flags must be 3 (SBPFVersion::V3 / SIMD-0500)");
    let phnum = u16::from_le_bytes(elf[56..58].try_into().unwrap()) as usize;
    assert!((1..=2).contains(&phnum), "{name}: strict sBPF v3 must have 1 or 2 PHDRs, got {phnum}");
    for i in 0..phnum {
        let off = 64 + i * 56;
        let p_type = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap());
        assert_eq!(p_type, 1, "{name}: PHDR[{i}] must be PT_LOAD (1), got {p_type} (no PT_DYNAMIC allowed)");
    }
}

fn load_so(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("build")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    if !name.starts_with("rust/") {
        assert_sbpf_v3_elf(name, &bytes);
    }
    bytes
}

fn send_ix(
    svm: &mut LiteSVM,
    payer: &Keypair,
    extra_signers: &[&Keypair],
    ix: Instruction,
) -> litesvm::types::TransactionResult {
    let blockhash = svm.latest_blockhash();
    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra_signers);
    let tx = Transaction::new(&signers, msg, blockhash);
    svm.send_transaction(tx)
}

/// Create and initialize a real SPL Token or SPL Token-2022 Mint (zero extra crate deps!).
fn create_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    mint_auth: Address,
    decimals: u8,
) -> Address {
    let mint_addr = Address::new_unique();
    create_mint_at(svm, payer, token_prog, mint_addr, mint_auth, decimals);
    mint_addr
}

/// The same, at an address the caller chooses.
fn create_mint_at(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    mint_addr: Address,
    mint_auth: Address,
    decimals: u8,
) {
    svm.set_account(
        mint_addr,
        Account {
            lamports: 10_000_000,
            data: vec![0u8; 82],
            owner: token_prog,
            ..Default::default()
        },
    )
    .unwrap();
    let mut data = Vec::with_capacity(35);
    data.push(20u8); // InitializeMint2
    data.push(decimals);
    data.extend_from_slice(mint_auth.as_ref());
    data.push(0u8); // COption::None freeze authority
    let ix = Instruction {
        program_id: token_prog,
        accounts: vec![AccountMeta::new(mint_addr, false)],
        data,
    };
    send_ix(svm, payer, &[], ix).expect("InitializeMint2 failed");
}

/// Create and initialize a real SPL Token or SPL Token-2022 TokenAccount.
fn create_token_account(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    mint: Address,
    owner: Address,
) -> Address {
    let acc_addr = Address::new_unique();
    create_token_account_at(svm, payer, token_prog, acc_addr, mint, owner);
    acc_addr
}

/// The same, at an address the caller chooses.
fn create_token_account_at(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    acc_addr: Address,
    mint: Address,
    owner: Address,
) {
    svm.set_account(
        acc_addr,
        Account {
            lamports: 10_000_000,
            data: vec![0u8; 165],
            owner: token_prog,
            ..Default::default()
        },
    )
    .unwrap();
    let mut data = Vec::with_capacity(33);
    data.push(18u8); // InitializeAccount3
    data.extend_from_slice(owner.as_ref());
    let ix = Instruction {
        program_id: token_prog,
        accounts: vec![
            AccountMeta::new(acc_addr, false),
            AccountMeta::new_readonly(mint, false),
        ],
        data,
    };
    send_ix(svm, payer, &[], ix).expect("InitializeAccount3 failed");
}

/// Mint SPL Token or Token-2022 tokens into `dest`.
fn mint_tokens(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    mint: Address,
    dest: Address,
    mint_auth: &Keypair,
    amount: u64,
) {
    let mut data = Vec::with_capacity(9);
    data.push(7u8); // MintTo
    data.extend_from_slice(&amount.to_le_bytes());
    let ix = Instruction {
        program_id: token_prog,
        accounts: vec![
            AccountMeta::new(mint, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(mint_auth.pubkey(), true),
        ],
        data,
    };
    send_ix(svm, payer, &[mint_auth], ix).expect("MintTo failed");
}

fn token_balance(svm: &LiteSVM, acc: &Address) -> u64 {
    let d = &svm.get_account(acc).expect("token acc missing").data;
    u64::from_le_bytes(d[64..72].try_into().unwrap())
}

fn test_noop() {
    let so = load_so("noop.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    let ix = Instruction { program_id, accounts: vec![], data: vec![] };
    let meta = send_ix(&mut svm, &payer, &[], ix).expect("noop failed");
    println!(
        "[PASS] Noop         | .so = {:>6} B | CUs = {:>5}",
        so.len(), meta.compute_units_consumed
    );
}

fn test_counter() {
    let so = load_so("counter.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let counter_kp = Keypair::new();
    let counter_addr = counter_kp.pubkey();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    svm.set_account(counter_addr, Account {
        lamports: 1_000_000, data: 999u64.to_le_bytes().to_vec(), owner: program_id, ..Default::default()
    }).unwrap();

    let m_init = send_ix(&mut svm, &payer, &[], Instruction {
        program_id, accounts: vec![AccountMeta::new(counter_addr, false)], data: vec![0u8],
    }).expect("init failed");
    assert_eq!(u64::from_le_bytes(svm.get_account(&counter_addr).unwrap().data[0..8].try_into().unwrap()), 0);

    let m_inc = send_ix(&mut svm, &payer, &[], Instruction {
        program_id, accounts: vec![AccountMeta::new(counter_addr, false)], data: vec![1u8],
    }).expect("inc failed");
    assert_eq!(u64::from_le_bytes(svm.get_account(&counter_addr).unwrap().data[0..8].try_into().unwrap()), 1);

    let mut add_data = vec![2u8];
    add_data.extend_from_slice(&41u64.to_le_bytes());
    let m_add = send_ix(&mut svm, &payer, &[], Instruction {
        program_id, accounts: vec![AccountMeta::new(counter_addr, false)], data: add_data,
    }).expect("add failed");
    assert_eq!(u64::from_le_bytes(svm.get_account(&counter_addr).unwrap().data[0..8].try_into().unwrap()), 42);

    // Overflow rejected
    let mut ovf = vec![2u8];
    ovf.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(send_ix(&mut svm, &payer, &[], Instruction {
        program_id, accounts: vec![AccountMeta::new(counter_addr, false)], data: ovf,
    }).is_err());

    // Unsigned reset rejected, signed reset accepted
    assert!(send_ix(&mut svm, &payer, &[], Instruction {
        program_id, accounts: vec![AccountMeta::new(counter_addr, false)], data: vec![3u8],
    }).is_err());
    send_ix(&mut svm, &payer, &[&counter_kp], Instruction {
        program_id, accounts: vec![AccountMeta::new(counter_addr, true)], data: vec![3u8],
    }).expect("reset failed");
    assert_eq!(u64::from_le_bytes(svm.get_account(&counter_addr).unwrap().data[0..8].try_into().unwrap()), 0);

    println!(
        "[PASS] Counter      | .so = {:>6} B | CUs: init={}, inc={}, add={}",
        so.len(), m_init.compute_units_consumed, m_inc.compute_units_consumed, m_add.compute_units_consumed
    );
}

fn test_vault() {
    let so = load_so("vault.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let auth = Keypair::new();
    let vault_addr = Address::new_unique();
    let dest_addr = Address::new_unique();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    svm.set_account(vault_addr, Account {
        lamports: 10_000_000, data: auth.pubkey().to_bytes().to_vec(), owner: program_id, ..Default::default()
    }).unwrap();
    svm.set_account(dest_addr, Account {
        lamports: 2_000_000, data: vec![], owner: SYSTEM_PROGRAM_ID, ..Default::default()
    }).unwrap();

    let meta = send_ix(&mut svm, &payer, &[&auth], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(auth.pubkey(), true),
            AccountMeta::new(vault_addr, false),
            AccountMeta::new(dest_addr, false),
        ],
        data: 3_500_000u64.to_le_bytes().to_vec(),
    }).expect("vault transfer failed");
    assert_eq!(svm.get_account(&vault_addr).unwrap().lamports, 6_500_000);
    assert_eq!(svm.get_account(&dest_addr).unwrap().lamports, 5_500_000);
    println!(
        "[PASS] Vault        | .so = {:>6} B | CUs = {:>5} (incl. 100 CU sol_log_)",
        so.len(), meta.compute_units_consumed
    );
}

fn test_hashcheck() {
    let so = load_so("hashcheck.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let state_addr = Address::new_unique();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    let mut clk = svm.get_sysvar::<Clock>();
    clk.slot = 123_456_789;
    svm.set_sysvar::<Clock>(&clk);
    svm.set_account(state_addr, Account {
        lamports: 1_000_000, data: vec![0u8; 40], owner: program_id, ..Default::default()
    }).unwrap();

    let payload = b"hello from formally verified Lean 4 on Solana SVM!";
    let meta = send_ix(&mut svm, &payer, &[], Instruction {
        program_id, accounts: vec![AccountMeta::new(state_addr, false)], data: payload.to_vec(),
    }).expect("hashcheck failed");
    let acc_data = svm.get_account(&state_addr).unwrap().data;
    let expected: [u8; 32] = Sha256::digest(payload).into();
    assert_eq!(&acc_data[0..32], &expected[..]);
    assert_eq!(u64::from_le_bytes(acc_data[32..40].try_into().unwrap()), 123_456_789);

    // Differential check against LeanSVM.Sha256 kernel-checked FIPS 180-4 NIST vectors ("", "abc", 56B two-block)
    let nist_vectors: &[(&[u8], [u8; 32])] = &[
        (b"", [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
            0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
        ]),
        (b"abc", [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ]),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", [
            0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
            0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
        ]),
    ];
    for (msg, want) in nist_vectors {
        send_ix(&mut svm, &payer, &[], Instruction {
            program_id, accounts: vec![AccountMeta::new(state_addr, false)], data: msg.to_vec(),
        }).expect("hashcheck NIST vector failed");
        let got = &svm.get_account(&state_addr).unwrap().data[0..32];
        assert_eq!(got, &want[..], "sol_sha256 NIST vector mismatch for len={}", msg.len());
    }
    println!(
        "[PASS] HashCheck    | .so = {:>6} B | CUs = {:>5} (sha256 + 3x NIST vectors + clock + log)",
        so.len(), meta.compute_units_consumed
    );
}

/// Test Multi-SPL Token (Token A) + SPL Token-2022 (Token B) Constant-Product AMM!
/// `Examples.PrivateSpend`: Poseidon(commitment, nullifier) by `sol_poseidon`, the proof's points by
/// `sol_alt_bn128_compression`, and the Groth16 pairing check by `sol_alt_bn128_group_op`, against
/// the verifying key the program keeps in `.rodata`. The proof is one of the circuit in
/// `scripts/zk-fixtures`: the sender knows the secret behind the commitment, and the
/// nullifier is that secret's.
fn test_private_spend() {
    use private_spend_fixture::{COMMITMENT, NULLIFIER, PROOF_A, PROOF_B, PROOF_C};

    let so = load_so("private_spend.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();

    let data = |a: &[u8; 32], b: &[u8; 64], c: &[u8; 32], commitment: &[u8; 32], nullifier: &[u8; 32]| {
        [&a[..], &b[..], &c[..], &commitment[..], &nullifier[..]].concat()
    };
    let mut send = |data: Vec<u8>| {
        svm.expire_blockhash();
        send_ix(&mut svm, &payer, &[], Instruction { program_id, accounts: vec![], data })
    };
    // A refused instruction, by the program's own custom error.
    let refused_with = |result: litesvm::types::TransactionResult, code: u32, what: &str| {
        let failed = result.err().unwrap_or_else(|| panic!("PrivateSpend accepted {what}"));
        assert!(
            format!("{:?}", failed.err).contains(&format!("Custom({code})")),
            "PrivateSpend refused {what} with {:?}, expected custom error {code}", failed.err
        );
    };

    // 1. The proof is accepted for the commitment and the nullifier it was made for.
    let meta = send(data(&PROOF_A, &PROOF_B, &PROOF_C, &COMMITMENT, &NULLIFIER))
        .expect("PrivateSpend refused a valid proof");

    // 2. Another nullifier for the same commitment: the pairing does not hold (error 7).
    let mut other_nullifier = NULLIFIER;
    other_nullifier[31] ^= 1;
    refused_with(send(data(&PROOF_A, &PROOF_B, &PROOF_C, &COMMITMENT, &other_nullifier)), 7, "another nullifier");

    // 3. Another commitment for the same nullifier (error 7).
    let mut other_commitment = COMMITMENT;
    other_commitment[31] ^= 1;
    refused_with(send(data(&PROOF_A, &PROOF_B, &PROOF_C, &other_commitment, &NULLIFIER)), 7, "another commitment");

    // 4. A changed proof point that is still on the curve: A's sign turned over, and C in A's place (error 7).
    let mut a_negated = PROOF_A;
    a_negated[0] ^= 0x80;
    refused_with(send(data(&a_negated, &PROOF_B, &PROOF_C, &COMMITMENT, &NULLIFIER)), 7, "the point -A for A");
    refused_with(send(data(&PROOF_C, &PROOF_B, &PROOF_C, &COMMITMENT, &NULLIFIER)), 7, "C in A's place");

    // 5. Bytes that are no point of the curve are refused by the decompression itself (error 2).
    refused_with(send(data(&[0xff; 32], &PROOF_B, &PROOF_C, &COMMITMENT, &NULLIFIER)), 2, "bytes that are no G1 point");

    // 6. A value that is not below the field's modulus is refused by `sol_poseidon` (error 1).
    let fr_modulus: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
    ];
    refused_with(send(data(&PROOF_A, &PROOF_B, &PROOF_C, &fr_modulus, &NULLIFIER)), 1, "the modulus as a commitment");

    // 7. Instruction data of the wrong length.
    let mut short = data(&PROOF_A, &PROOF_B, &PROOF_C, &COMMITMENT, &NULLIFIER);
    short.pop();
    assert!(send(short).is_err(), "PrivateSpend accepted instruction data one byte short");

    println!(
        "[PASS] PrivateSpend | .so = {:>6} B | CUs = {:>5} (poseidon + 3x decompress + G1 mul/add + 4-pair Groth16 pairing)",
        so.len(), meta.compute_units_consumed
    );
}

/// `Examples.ShieldedPool`: someone deposits 5 SOL and the holder deposits 12.45 SOL. The holder
/// withdraws 3.56 SOL to an address that never touched the pool, sends a friend 2 SOL of the 8.89
/// SOL left without a lamport leaving the pool, and the friend withdraws it. No proof names a
/// deposit. Someone else's deposit lands between the first proof being built and being used, and
/// the proof is still good. The roots the program computes are compared with the ones
/// `scripts/zk-fixtures` computed off chain. Each nullifier has an account of its own, and a note
/// is spent once.
///
/// Then `Examples.TimelockRing`, a ring: someone deposits 4 SOL into it. The pool refuses to spend
/// that note for anyone but the ring's authority, which only the ring's program can make sign. The
/// ring refuses before its slot, and from that slot on the holder's proof takes the 4 SOL out.
///
/// Then tokens. 250.75 of an SPL token goes in, 100.25 comes out to a token account, and the rest is
/// split between two notes inside the pool. A Token-2022 token is deposited into the ring and taken
/// out through it. A token's note cannot be taken out as SOL or as another token.
///
/// Last, `Examples.AllowlistRing`: a ring whose notes name a member, a wallet. Alice pays Bob inside it
/// and Bob takes his payment out. The ring signs only for the member a note names, and only if that
/// member and the members the new notes name are on its list.
///
/// A spend can be carried to the chain by someone else for a fee out of the note, to an account and
/// until a slot that the proof is bound to. The friend's withdrawal and the token's are carried so.
///
/// Then joins. One spend takes two notes, 6.89 SOL and 3.11 SOL, and pays out 10 SOL, and one takes
/// two notes of the token. Neither note of a join can be spent again, and a spent note cannot be joined.
fn test_shielded_pool() {
    use shielded_pool_fixture::*;
    const POOL_LEN: usize = 1768;
    const NULLIFIER_RENT: u64 = 890_880;
    const NEVER_A_ROOT: [u8; 32] = [0x11; 32];
    const NO_RING: [u8; 32] = [0; 32];
    const NO_SECOND_NOTE: [u8; 32] = [0; 32];
    const NO_DATA: [u8; 32] = [0; 32];

    let so = load_so("shielded_pool.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    // The nullifiers' accounts are program addresses, so the program's own address is fixed.
    let program_id = Address::new_from_array(PROGRAM_ID);
    let pool = Address::new_unique();
    let recipient = Address::new_from_array(RECIPIENT);
    let friend = Address::new_from_array(FRIEND);
    let stranger = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    svm.set_account(pool, Account {
        lamports: 20_000_000, data: vec![0u8; POOL_LEN], owner: program_id, ..Default::default()
    }).unwrap();
    for address in [recipient, friend, stranger] {
        svm.set_account(address, Account {
            lamports: 1_000_000, data: vec![], owner: SYSTEM_PROGRAM_ID, ..Default::default()
        }).unwrap();
    }

    let root = |svm: &LiteSVM| svm.get_account(&pool).unwrap().data[16..48].to_vec();
    let leaves = |svm: &LiteSVM| u64::from_le_bytes(svm.get_account(&pool).unwrap().data[8..16].try_into().unwrap());
    let lamports = |svm: &LiteSVM, address: &Address| svm.get_account(address).unwrap().lamports;
    // A nullifier's account is spent once this program owns it.
    let spent = |svm: &LiteSVM, account: &Address| svm.get_account(account).map(|a| a.owner == program_id).unwrap_or(false);
    // The pool's authority is the program address of the seeds "pool" and the pool's address. It controls
    // the pool's token accounts, and init has the runtime show that the account it is given is that address.
    let (pool_authority, pool_bump) = Address::find_program_address(&[b"pool", pool.as_ref()], &program_id);
    let init_with = |authority: Address, bump: u8| Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: vec![0u8, bump],
    };
    let init = || init_with(pool_authority, pool_bump);
    // A deposit names the note's owner, Poseidon(the holder's key, the note's blinding), its ring and its
    // data for that ring, and carries the note sealed to its holder, which the program does not read.
    let deposit_carrying = |depositor: Address, signs: bool, amount: u64, owner: &[u8; 32], note: &[u8; 88], ring: &[u8; 32], data: &[u8; 32]| Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(depositor, signs),
            AccountMeta::new(pool, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: [&[1u8][..], &amount.to_le_bytes()[..], &owner[..], &ring[..], &data[..], &note[..]].concat(),
    };
    let deposit_into = |depositor: Address, signs: bool, amount: u64, owner: &[u8; 32], note: &[u8; 88], ring: &[u8; 32]| {
        deposit_carrying(depositor, signs, amount, owner, note, ring, &NO_DATA)
    };
    let deposit = |depositor: Address, signs: bool, amount: u64, owner: &[u8; 32], note: &[u8; 88]| {
        deposit_into(depositor, signs, amount, owner, note, &NO_RING)
    };
    // A spend: the proof's three points, the nullifier, the two new leaves, the root the proof was built
    // against, the address of the nullifier's account, the two new notes, each sealed to its holder, and
    // what the spend says about being carried to the chain: the account its fee goes to, the fee and the last
    // slot it is good in. Last, the data of the notes it spends and of its two new notes, for their rings.
    type Spend<'a> = (&'a [u8; 32], &'a [u8; 64], &'a [u8; 32], &'a [u8; 32], &'a [u8; 32], &'a [u8; 32], &'a [u8; 32], Address, &'a [u8; 176], Address, u64, u64, &'a [u8; 96]);
    // The instruction data of a spend ends with the ring of its two new notes, its second nullifier, which
    // is zero for a spend of one note, the two sealed notes, the fee, the last slot and the notes' data.
    let join_data = |s: Spend, amount: u64, out_ring: &[u8; 32], nullifier2: &[u8; 32]| -> Vec<u8> {
        [&[2u8][..], &s.0[..], &s.1[..], &s.2[..], &s.3[..], &s.4[..], &s.5[..], &amount.to_le_bytes()[..], &s.6[..], &out_ring[..], &nullifier2[..], &s.8[..], &s.10.to_le_bytes()[..], &s.11.to_le_bytes()[..], &s.12[..]].concat()
    };
    let spend_data = |s: Spend, amount: u64, out_ring: &[u8; 32]| join_data(s, amount, out_ring, &NO_SECOND_NOTE);
    let first_accounts = |to: Address, nullifier_account: Address, nullifier2_account: Address| vec![
        AccountMeta::new(pool, false),
        AccountMeta::new(to, false),
        AccountMeta::new(nullifier_account, false),
        AccountMeta::new(nullifier2_account, false),
        AccountMeta::new(payer.pubkey(), true),
        AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
    ];
    // A spend of SOL: those six, and the account the fee goes to.
    let join_accounts = |to: Address, s: Spend, nullifier2_account: Address| {
        [first_accounts(to, s.7, nullifier2_account), vec![AccountMeta::new(s.9, false)]].concat()
    };
    // With one note, the account in the second nullifier's place is not looked at. Any account does: here
    // an address nothing lives at, so that every account of a spend is passed once, as a ring asks.
    let no_second_account = Address::new_unique();
    let spend_accounts = |to: Address, s: Spend| join_accounts(to, s, no_second_account);
    let spend = |to: Address, s: Spend, amount: u64| Instruction {
        program_id, accounts: spend_accounts(to, s), data: spend_data(s, amount, &NO_RING),
    };
    let first_account = Address::new_from_array(FIRST_NULLIFIER_ACCOUNT);
    let second_account = Address::new_from_array(SECOND_NULLIFIER_ACCOUNT);
    let third_account = Address::new_from_array(THIRD_NULLIFIER_ACCOUNT);
    let first: Spend = (&FIRST_A, &FIRST_B, &FIRST_C, &FIRST_NULLIFIER, &FIRST_OUT1, &FIRST_OUT2, &FIRST_ROOT, first_account, &FIRST_NOTES, Address::new_from_array(FIRST_RELAYER), FIRST_FEE, FIRST_EXPIRY, &FIRST_DATA);
    let second: Spend = (&SECOND_A, &SECOND_B, &SECOND_C, &SECOND_NULLIFIER, &SECOND_OUT1, &SECOND_OUT2, &SECOND_ROOT, second_account, &SECOND_NOTES, Address::new_from_array(SECOND_RELAYER), SECOND_FEE, SECOND_EXPIRY, &SECOND_DATA);
    let third: Spend = (&THIRD_A, &THIRD_B, &THIRD_C, &THIRD_NULLIFIER, &THIRD_OUT1, &THIRD_OUT2, &THIRD_ROOT, third_account, &THIRD_NOTES, Address::new_from_array(THIRD_RELAYER), THIRD_FEE, THIRD_EXPIRY, &THIRD_DATA);
    let send = |svm: &mut LiteSVM, ix: Instruction| {
        svm.expire_blockhash();
        send_ix(svm, &payer, &[], ix)
    };
    let refused_with = |result: litesvm::types::TransactionResult, code: u32, what: &str| {
        let failed = result.err().unwrap_or_else(|| panic!("ShieldedPool accepted {what}"));
        assert!(
            format!("{:?}", failed.err).contains(&format!("Custom({code})")),
            "ShieldedPool refused {what} with {:?}, expected custom error {code}", failed.err
        );
    };

    // 1. Init: the empty tree's root, once.
    assert!(send(&mut svm, deposit(payer.pubkey(), true, HOLDER_AMOUNT, &HOLDER_OWNER, &HOLDER_NOTE)).is_err(), "deposit before init");
    assert!(send(&mut svm, init_with(stranger, pool_bump)).is_err(), "an init with an authority that is not the pool's");
    assert!(send(&mut svm, init_with(pool_authority, pool_bump.wrapping_sub(1))).is_err(), "an init with another last seed");
    let c_init = send(&mut svm, init()).expect("init failed").compute_units_consumed;
    assert_eq!(root(&svm), EMPTY_ROOT, "the empty tree's root");
    assert!(send(&mut svm, init()).is_err(), "a second init");

    // 2. Two deposits of different amounts: 5 SOL, then 12.45 SOL. Each root is the one computed off chain,
    //    so each leaf is Poseidon(the amount the program took, the note's owner, no ring, SOL).
    let pool_before = lamports(&svm, &pool);
    send(&mut svm, deposit(payer.pubkey(), true, OTHER_AMOUNT, &OTHER_OWNER, &OTHER_NOTE)).expect("first deposit failed");
    assert_eq!(root(&svm), ROOT_AFTER_ONE, "the root after one deposit");
    let c_deposit = send(&mut svm, deposit(payer.pubkey(), true, HOLDER_AMOUNT, &HOLDER_OWNER, &HOLDER_NOTE)).expect("second deposit failed").compute_units_consumed;
    assert_eq!(root(&svm), ROOT_AFTER_TWO, "the root after two deposits");
    assert_eq!(leaves(&svm), 2);
    assert_eq!(lamports(&svm, &pool), pool_before + OTHER_AMOUNT + HOLDER_AMOUNT);

    // 3. Deposits that are refused and change nothing: unsigned, of nothing, and for a key that is no field element.
    assert!(send(&mut svm, deposit(stranger, false, HOLDER_AMOUNT, &HOLDER_OWNER, &HOLDER_NOTE)).is_err(), "an unsigned deposit");
    refused_with(send(&mut svm, deposit(payer.pubkey(), true, 0, &HOLDER_OWNER, &HOLDER_NOTE)), 11, "a deposit of nothing");
    refused_with(send(&mut svm, deposit(payer.pubkey(), true, HOLDER_AMOUNT, &[0xff; 32], &HOLDER_NOTE)), 1, "an owner that is no field element");
    refused_with(send(&mut svm, deposit_into(payer.pubkey(), true, HOLDER_AMOUNT, &HOLDER_OWNER, &HOLDER_NOTE, &[0xff; 32])), 1, "a ring that is no field element");
    let mut short = deposit(payer.pubkey(), true, HOLDER_AMOUNT, &HOLDER_OWNER, &HOLDER_NOTE);
    short.data.truncate(105);
    assert!(send(&mut svm, short).is_err(), "a deposit that carries no note");
    assert_eq!(root(&svm), ROOT_AFTER_TWO);
    assert_eq!(lamports(&svm, &pool), pool_before + OTHER_AMOUNT + HOLDER_AMOUNT);

    // 4. A proof pays its amount, to its recipient, with its two new notes and its nullifier, and nothing else
    //    (error 7: not proved). One lamport more than was proved is refused like any other amount.
    refused_with(send(&mut svm, spend(recipient, first, WITHDRAWN + 1)), 7, "one lamport more than the proof allows");
    refused_with(send(&mut svm, spend(recipient, first, HOLDER_AMOUNT)), 7, "the whole note on a proof for part of it");
    refused_with(send(&mut svm, spend(recipient, first, 0)), 7, "nothing paid on a proof for a payment");
    refused_with(send(&mut svm, spend(stranger, first, WITHDRAWN)), 7, "a payment to another address");
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, &SECOND_OUT1, first.5, first.6, first.7, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 7, "another first note");
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.5, first.4, first.6, first.7, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 7, "the two new notes the other way round");
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, &SECOND_NULLIFIER, first.4, first.5, first.6, first.7, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 7, "another nullifier");
    refused_with(send(&mut svm, spend(recipient, (second.0, second.1, second.2, first.3, first.4, first.5, first.6, first.7, second.8, second.9, second.10, second.11, second.12), WITHDRAWN)), 7, "another proof");
    // The proof says its two new notes are in no ring, so they cannot be put in one.
    refused_with(
        send(&mut svm, Instruction { program_id, accounts: spend_accounts(recipient, first), data: spend_data(first, WITHDRAWN, &RING) }),
        7, "new notes in a ring the proof does not name",
    );
    // A root the pool never had, or has not reached yet, is refused before the proof is looked at (error 12).
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.4, first.5, &NEVER_A_ROOT, first.7, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 12, "a root the pool never had");
    refused_with(send(&mut svm, spend(recipient, second, 0)), 12, "a root the pool has not reached");
    // The right proof with an account that is not its nullifier's: the program asks the runtime for the
    // nullifier's address and takes no other (error 14).
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.4, first.5, first.6, second_account, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 14, "another nullifier's account");
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.4, first.5, first.6, stranger, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 14, "an account that is no nullifier's");
    // The proof is for the two sealed notes it was made with. One bit changed on the way, or the two the
    // other way round, and it does not fit.
    let mut changed = FIRST_NOTES;
    changed[100] ^= 1;
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.4, first.5, first.6, first.7, &changed, first.9, first.10, first.11, first.12), WITHDRAWN)), 7, "a sealed note changed on the way");
    let mut swapped = [0u8; 176];
    swapped[..88].copy_from_slice(&FIRST_NOTES[88..]);
    swapped[88..].copy_from_slice(&FIRST_NOTES[..88]);
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.4, first.5, first.6, first.7, &swapped, first.9, first.10, first.11, first.12), WITHDRAWN)), 7, "the two sealed notes the other way round");
    assert!(!spent(&svm, &first_account), "a refused spend marks no nullifier");
    assert_eq!(root(&svm), ROOT_AFTER_TWO, "a refused spend adds no leaf");

    // 4b. Someone else's deposit lands first, and the root moves on. The first proof was built against the
    //     root before it, which the pool still remembers.
    assert_eq!(FIRST_ROOT, ROOT_AFTER_TWO);
    send(&mut svm, deposit(payer.pubkey(), true, LATE_AMOUNT, &LATE_OWNER, &LATE_NOTE)).expect("the late deposit failed");
    assert_eq!(root(&svm), ROOT_AFTER_LATE, "the root after the late deposit");
    assert_ne!(root(&svm), FIRST_ROOT, "the root moved on after the first proof was built");

    // 5. The withdrawal: 3.56 SOL of the 12.45 SOL note to the recipient. The nullifier's account becomes the
    //    program's, and the 8.89 SOL left joins the tree as a new note of the holder's.
    let recipient_before = lamports(&svm, &recipient);
    let c_withdraw = send(&mut svm, spend(recipient, first, WITHDRAWN)).expect("withdrawal failed").compute_units_consumed;
    assert_eq!(WITHDRAWN + LEFT, HOLDER_AMOUNT);
    assert_eq!(lamports(&svm, &recipient), recipient_before + WITHDRAWN);
    assert_eq!(lamports(&svm, &pool), pool_before + OTHER_AMOUNT + HOLDER_AMOUNT + LATE_AMOUNT - WITHDRAWN);
    assert!(spent(&svm, &first_account), "the nullifier's account is the program's");
    assert_eq!(lamports(&svm, &first_account), NULLIFIER_RENT);
    assert_eq!(leaves(&svm), 5);
    assert_eq!(root(&svm), ROOT_AFTER_FIRST, "the root with the two new notes");

    // 6. The same spend again: the note is spent (error 8), and nothing moves. With any other account in the
    //    nullifier's place, the program refuses it (error 14), so the note has no second account to spend from.
    refused_with(send(&mut svm, spend(recipient, first, WITHDRAWN)), 8, "a second spend of the same note");
    refused_with(send(&mut svm, spend(recipient, (first.0, first.1, first.2, first.3, first.4, first.5, first.6, stranger, first.8, first.9, first.10, first.11, first.12), WITHDRAWN)), 14, "the spent note through another account");
    assert_eq!(lamports(&svm, &recipient), recipient_before + WITHDRAWN);
    assert_eq!(root(&svm), ROOT_AFTER_FIRST);

    // 7. The private transfer: the holder sends 2 SOL of the 8.89 SOL note to a note for the friend's key and
    //    keeps 6.89 SOL. Nothing is paid out, so no balance moves, and the instruction carries no amount but zero.
    assert_eq!(SENT + KEPT, LEFT);
    let pool_mid = lamports(&svm, &pool);
    let c_transfer = send(&mut svm, spend(recipient, second, 0)).expect("private transfer failed").compute_units_consumed;
    assert_eq!(lamports(&svm, &pool), pool_mid, "a private transfer moves nothing out of the pool");
    assert_eq!(lamports(&svm, &recipient), recipient_before + WITHDRAWN);
    assert!(spent(&svm, &second_account));
    assert_eq!(leaves(&svm), 7);
    assert_eq!(root(&svm), ROOT_AFTER_SECOND);

    // 8. The friend's note is theirs to spend, and they have no SOL to send a transaction with. Someone else
    //    carries the spend to the chain: here the payer, who pays for the transaction and the nullifier's
    //    account. The proof names their fee, the account it goes to and the last slot the spend is good in,
    //    and whoever carries it can change none of the three.
    let fee_account = third.9;
    let paid_to_friend = SENT - THIRD_FEE;
    assert!(THIRD_FEE > 0 && fee_account != payer.pubkey());
    // The clock is put at the spend's last slot, where it is still good.
    let mut clock = svm.get_sysvar::<Clock>();
    let slot_now = clock.slot;
    clock.slot = THIRD_EXPIRY;
    svm.set_sysvar::<Clock>(&clock);
    refused_with(send(&mut svm, spend(friend, third, paid_to_friend + 1)), 7, "more than the friend's note holds");
    refused_with(
        send(&mut svm, spend(friend, (third.0, third.1, third.2, third.3, third.4, third.5, third.6, third.7, third.8, third.9, THIRD_FEE + 1, third.11, third.12), paid_to_friend - 1)),
        7, "a bigger fee than the proof names",
    );
    refused_with(
        send(&mut svm, spend(friend, (third.0, third.1, third.2, third.3, third.4, third.5, third.6, third.7, third.8, stranger, third.10, third.11, third.12), paid_to_friend)),
        7, "the fee to another account",
    );
    refused_with(
        send(&mut svm, spend(friend, (third.0, third.1, third.2, third.3, third.4, third.5, third.6, third.7, third.8, third.9, third.10, THIRD_EXPIRY + 1, third.12), paid_to_friend)),
        7, "a later last slot than the proof names",
    );
    // One slot later the spend is refused (error 15), whoever sends it. Back in its last slot it is taken.
    clock.slot = THIRD_EXPIRY + 1;
    svm.set_sysvar::<Clock>(&clock);
    refused_with(send(&mut svm, spend(friend, third, paid_to_friend)), 15, "a spend after its last slot");
    assert!(!spent(&svm, &third_account));
    clock.slot = THIRD_EXPIRY;
    svm.set_sysvar::<Clock>(&clock);
    let friend_before = lamports(&svm, &friend);
    let fee_before = svm.get_account(&fee_account).map(|a| a.lamports).unwrap_or(0);
    let c_relayed = send(&mut svm, spend(friend, third, paid_to_friend)).expect("the friend's withdrawal failed").compute_units_consumed;
    assert_eq!(lamports(&svm, &friend), friend_before + paid_to_friend);
    assert_eq!(lamports(&svm, &fee_account), fee_before + THIRD_FEE);
    assert_eq!(lamports(&svm, &pool), pool_mid - SENT);
    assert!(spent(&svm, &third_account));
    assert_eq!(root(&svm), ROOT_AFTER_THIRD);
    refused_with(send(&mut svm, spend(friend, third, paid_to_friend)), 8, "the friend's note a second time");
    clock.slot = slot_now.max(THIRD_EXPIRY);
    svm.set_sysvar::<Clock>(&clock);
    // What is left in the pool is the two other deposits, 5 SOL and 1 SOL, and the 6.89 SOL the holder kept.
    assert_eq!(lamports(&svm, &pool), pool_before + OTHER_AMOUNT + LATE_AMOUNT + KEPT);

    // 9. A ring. Examples.TimelockRing runs at its own address, and its config account holds the slot from
    //    which its notes may move, the pool's address and the last seed of its authority's address. The
    //    authority is the address Solana derives from those seeds, which is the one the proofs were built for.
    const CONFIG_LEN: usize = 56;
    let ring_so = load_so("timelock_ring.so");
    let ring_id = Address::new_from_array(TIMELOCK_PROGRAM_ID);
    let config = Address::new_from_array(TIMELOCK_CONFIG);
    let authority = Address::new_from_array(TIMELOCK_AUTHORITY);
    assert_eq!(
        Address::find_program_address(&[b"ring", config.as_ref()], &ring_id), (authority, TIMELOCK_BUMP),
        "the ring's authority is the program address of its seeds"
    );
    svm.add_program(ring_id, &ring_so).unwrap();
    let ring_config = |svm: &mut LiteSVM, address: Address| svm.set_account(address, Account {
        lamports: 2_000_000, data: vec![0u8; CONFIG_LEN], owner: ring_id, ..Default::default()
    }).unwrap();
    ring_config(&mut svm, config);
    // The ring asks the runtime for its authority's address and last seed, so nobody supplies either.
    let ring_init = |config: Address, unlock: u64, pool_program: Address| Instruction {
        program_id: ring_id,
        accounts: vec![AccountMeta::new(config, false)],
        data: [&[0u8][..], &unlock.to_le_bytes()[..], pool_program.as_ref()].concat(),
    };
    // A spend through the ring: the ring's three accounts, then the pool's own accounts and the pool's own data.
    let ring_call = |config: Address, authority: Address, pool_program: Address, accounts: Vec<AccountMeta>, data: Vec<u8>| Instruction {
        program_id: ring_id,
        accounts: [
            vec![
                AccountMeta::new_readonly(config, false),
                AccountMeta::new_readonly(authority, false),
                AccountMeta::new_readonly(pool_program, false),
            ],
            accounts,
        ].concat(),
        data,
    };
    let through_ring = |config: Address, authority: Address, pool_program: Address, to: Address, s: Spend, amount: u64| {
        ring_call(config, authority, pool_program, spend_accounts(to, s), spend_data(s, amount, &NO_RING))
    };
    let fourth_account = Address::new_from_array(FOURTH_NULLIFIER_ACCOUNT);
    let fourth: Spend = (&FOURTH_A, &FOURTH_B, &FOURTH_C, &FOURTH_NULLIFIER, &FOURTH_OUT1, &FOURTH_OUT2, &FOURTH_ROOT, fourth_account, &FOURTH_NOTES, Address::new_from_array(FOURTH_RELAYER), FOURTH_FEE, FOURTH_EXPIRY, &FOURTH_DATA);
    let ring_refused_with = |result: litesvm::types::TransactionResult, error: &str, what: &str| {
        let failed = result.err().unwrap_or_else(|| panic!("TimelockRing accepted {what}"));
        assert!(
            format!("{:?}", failed.err).contains(error),
            "TimelockRing refused {what} with {:?}, expected {error}", failed.err
        );
    };

    // 9a. The ring's config is written once. Before it is, the ring does nothing.
    let unlock_slot = svm.get_sysvar::<Clock>().slot + 1_000;
    ring_refused_with(send(&mut svm, through_ring(config, authority, program_id, recipient, fourth, LOCKED_AMOUNT)), "UninitializedAccount", "a spend before its init");
    let c_ring_init = send(&mut svm, ring_init(config, unlock_slot, program_id)).expect("the ring's init failed").compute_units_consumed;
    ring_refused_with(send(&mut svm, ring_init(config, 0, program_id)), "AccountAlreadyInitialized", "a second init that would open it at once");
    ring_refused_with(send(&mut svm, ring_init(stranger, 0, program_id)), "IllegalOwner", "an init of an account that is not its own");

    // 9b. A deposit of 4 SOL into the ring. Anyone can make one: the ring is only a value in the leaf.
    let pool_ringed = lamports(&svm, &pool);
    send(&mut svm, deposit_into(payer.pubkey(), true, LOCKED_AMOUNT, &LOCKED_OWNER, &LOCKED_NOTE, &RING)).expect("the deposit into the ring failed");
    assert_eq!(root(&svm), ROOT_AFTER_LOCKED, "the root after the deposit into the ring");
    assert_eq!(FOURTH_ROOT, ROOT_AFTER_LOCKED);

    // 9c. The holder's proof is good, and the pool still does not take it without the ring: with no
    //     authority the note is in no ring, and the proof does not fit (error 7). The authority cannot sign
    //     a transaction, having no key. Another account that does sign is another ring.
    refused_with(send(&mut svm, spend(recipient, fourth, LOCKED_AMOUNT)), 7, "a ringed note with no ring");
    let with_sixth = |sixth: AccountMeta| Instruction {
        program_id,
        accounts: [spend_accounts(recipient, fourth), vec![sixth]].concat(),
        data: spend_data(fourth, LOCKED_AMOUNT, &NO_RING),
    };
    let unsigned = send(&mut svm, with_sixth(AccountMeta::new_readonly(authority, false)));
    assert!(
        format!("{:?}", unsigned.err().expect("ShieldedPool took a ring's note without its signature").err).contains("MissingRequiredSignature"),
        "the authority named and not signing"
    );
    let impostor = Keypair::new();
    svm.expire_blockhash();
    refused_with(
        send_ix(&mut svm, &payer, &[&impostor], with_sixth(AccountMeta::new_readonly(impostor.pubkey(), true))),
        7, "a ringed note signed for by another account",
    );

    // 9d. Through the ring, before its slot: the ring refuses (its error 20) and calls nothing.
    assert!(svm.get_sysvar::<Clock>().slot < unlock_slot);
    ring_refused_with(send(&mut svm, through_ring(config, authority, program_id, recipient, fourth, LOCKED_AMOUNT)), "Custom(20)", "a spend before its slot");
    let mut clock = svm.get_sysvar::<Clock>();
    clock.slot = unlock_slot - 1;
    svm.set_sysvar::<Clock>(&clock);
    ring_refused_with(send(&mut svm, through_ring(config, authority, program_id, recipient, fourth, LOCKED_AMOUNT)), "Custom(20)", "a spend one slot early");
    // The ring calls the pool its config names and no other program.
    ring_refused_with(send(&mut svm, through_ring(config, authority, stranger, recipient, fourth, LOCKED_AMOUNT)), "IncorrectProgramId", "a call into another program");
    // Another ring, open from slot 0, cannot move this ring's notes: its own authority is another address,
    // and the runtime does not let it sign for this one.
    let open_config = Address::new_unique();
    let (open_authority, _) = Address::find_program_address(&[b"ring", open_config.as_ref()], &ring_id);
    ring_config(&mut svm, open_config);
    send(&mut svm, ring_init(open_config, 0, program_id)).expect("the open ring's init failed");
    assert!(send(&mut svm, through_ring(open_config, authority, program_id, recipient, fourth, LOCKED_AMOUNT)).is_err(), "another ring signing for this one");
    ring_refused_with(send(&mut svm, through_ring(open_config, open_authority, program_id, recipient, fourth, LOCKED_AMOUNT)), "Custom(7)", "another ring spending this ring's note as its own");
    assert!(!spent(&svm, &fourth_account), "a refused spend marks no nullifier");
    assert_eq!(root(&svm), ROOT_AFTER_LOCKED);
    assert_eq!(lamports(&svm, &pool), pool_ringed + LOCKED_AMOUNT);

    // 9e. From its slot on, the ring calls the pool with its authority signing, and the pool checks the proof
    //     as it does any other: one lamport more than the note holds is refused by the pool (error 7).
    clock.slot = unlock_slot;
    svm.set_sysvar::<Clock>(&clock);
    ring_refused_with(send(&mut svm, through_ring(config, authority, program_id, recipient, fourth, LOCKED_AMOUNT + 1)), "Custom(7)", "more than the ring's note holds");
    let recipient_ringed = lamports(&svm, &recipient);
    let c_ring_spend = send(&mut svm, through_ring(config, authority, program_id, recipient, fourth, LOCKED_AMOUNT)).expect("the spend through the ring failed").compute_units_consumed;
    assert_eq!(lamports(&svm, &recipient), recipient_ringed + LOCKED_AMOUNT);
    assert_eq!(lamports(&svm, &pool), pool_ringed);
    assert!(spent(&svm, &fourth_account), "the ring's note is spent");
    assert_eq!(root(&svm), ROOT_AFTER_FOURTH, "the root after the ring's note is spent");
    ring_refused_with(send(&mut svm, through_ring(config, authority, program_id, recipient, fourth, LOCKED_AMOUNT)), "Custom(8)", "the ring's note a second time");

    // 10. Tokens. A token's notes are of its asset, the hash of its mint's address, and its tokens are held
    //     in a token account that the pool's authority controls.
    let mint_authority = Keypair::new();
    let token_mint = Address::new_from_array(TOKEN_MINT);
    let token_recipient = Address::new_from_array(TOKEN_RECIPIENT);
    create_mint_at(&mut svm, &payer, SPL_TOKEN_ID, token_mint, mint_authority.pubkey(), 6);
    let holder_tokens = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, token_mint, payer.pubkey());
    mint_tokens(&mut svm, &payer, SPL_TOKEN_ID, token_mint, holder_tokens, &mint_authority, 1_000_000_000);
    let vault = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, token_mint, pool_authority);
    let strangers_tokens = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, token_mint, stranger);
    create_token_account_at(&mut svm, &payer, SPL_TOKEN_ID, token_recipient, token_mint, stranger);
    // The token account the fee of the token's withdrawal goes to.
    let token_fee_account = Address::new_from_array(FIFTH_RELAYER);
    create_token_account_at(&mut svm, &payer, SPL_TOKEN_ID, token_fee_account, token_mint, stranger);
    // A second token, of the Token-2022 program, with nine decimals.
    let mint22 = Address::new_from_array(TOKEN22_MINT);
    let recipient22 = Address::new_from_array(TOKEN22_RECIPIENT);
    create_mint_at(&mut svm, &payer, SPL_TOKEN_2022_ID, mint22, mint_authority.pubkey(), 9);
    let holder22 = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint22, payer.pubkey());
    mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, mint22, holder22, &mint_authority, 500_000_000_000);
    let vault22 = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint22, pool_authority);
    create_token_account_at(&mut svm, &payer, SPL_TOKEN_2022_ID, recipient22, mint22, stranger);

    let deposit_tokens = |token_program: Address, source: Address, vault: Address, mint: Address, amount: u64, owner: &[u8; 32], note: &[u8; 88], ring: &[u8; 32]| Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(pool, false),
            AccountMeta::new(source, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(token_program, false),
        ],
        data: [&[3u8][..], &amount.to_le_bytes()[..], &owner[..], &ring[..], &NO_DATA[..], &note[..]].concat(),
    };
    // A spend of tokens: the first six accounts of a spend, then the pool's token account, its authority, the
    // mint, the token program and the token account the fee goes to. The data is a spend's, with 4 for its
    // first byte.
    let token_join_accounts = |to: Address, s: Spend, nullifier2_account: Address, authority: Address, vault: Address, mint: Address, token_program: Address| [
        first_accounts(to, s.7, nullifier2_account),
        vec![
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(token_program, false),
            AccountMeta::new(s.9, false),
        ],
    ].concat();
    let token_spend_accounts = |to: Address, s: Spend, authority: Address, vault: Address, mint: Address, token_program: Address| {
        token_join_accounts(to, s, no_second_account, authority, vault, mint, token_program)
    };
    let token_spend_data = |s: Spend, amount: u64| -> Vec<u8> {
        let mut data = spend_data(s, amount, &NO_RING);
        data[0] = 4;
        data
    };
    let spend_tokens = |to: Address, s: Spend, amount: u64| Instruction {
        program_id,
        accounts: token_spend_accounts(to, s, pool_authority, vault, token_mint, SPL_TOKEN_ID),
        data: token_spend_data(s, amount),
    };

    // 10a. Deposits that are refused: into a token account the pool does not control, into the pool's token
    //      account for another token, of nothing, and with a program that is no token program.
    refused_with(send(&mut svm, deposit_tokens(SPL_TOKEN_ID, holder_tokens, strangers_tokens, token_mint, TOKEN_AMOUNT, &TOKEN_OWNER, &TOKEN_NOTE, &NO_RING)), 13, "a deposit into a token account that is not the pool's");
    assert!(send(&mut svm, deposit_tokens(SPL_TOKEN_ID, holder_tokens, vault22, token_mint, TOKEN_AMOUNT, &TOKEN_OWNER, &TOKEN_NOTE, &NO_RING)).is_err(), "a deposit into the pool's account for another token");
    refused_with(send(&mut svm, deposit_tokens(SPL_TOKEN_ID, holder_tokens, vault, token_mint, 0, &TOKEN_OWNER, &TOKEN_NOTE, &NO_RING)), 11, "a deposit of no tokens");
    assert!(send(&mut svm, deposit_tokens(SYSTEM_PROGRAM_ID, holder_tokens, vault, token_mint, TOKEN_AMOUNT, &TOKEN_OWNER, &TOKEN_NOTE, &NO_RING)).is_err(), "a deposit with no token program");
    assert_eq!(token_balance(&svm, &vault), 0);
    assert_eq!(root(&svm), ROOT_AFTER_FOURTH);

    // 10b. 250.75 of the token goes in. The root is the one computed off chain for a leaf of that amount and
    //      that mint's asset, so the note is of what the pool's token account received.
    let c_token_deposit = send(&mut svm, deposit_tokens(SPL_TOKEN_ID, holder_tokens, vault, token_mint, TOKEN_AMOUNT, &TOKEN_OWNER, &TOKEN_NOTE, &NO_RING)).expect("the token deposit failed").compute_units_consumed;
    assert_eq!(token_balance(&svm, &vault), TOKEN_AMOUNT);
    assert_eq!(root(&svm), ROOT_AFTER_TOKEN_DEPOSIT, "the root after the token deposit");
    assert_eq!(FIFTH_ROOT, ROOT_AFTER_TOKEN_DEPOSIT);

    // 10c. The token's note is not SOL and not another token. Taken out as SOL, the asset is zero and the
    //      proof does not fit. Taken out as the second token, the asset is that mint's and it does not fit.
    let fifth_account = Address::new_from_array(FIFTH_NULLIFIER_ACCOUNT);
    let fifth: Spend = (&FIFTH_A, &FIFTH_B, &FIFTH_C, &FIFTH_NULLIFIER, &FIFTH_OUT1, &FIFTH_OUT2, &FIFTH_ROOT, fifth_account, &FIFTH_NOTES, Address::new_from_array(FIFTH_RELAYER), FIFTH_FEE, FIFTH_EXPIRY, &FIFTH_DATA);
    let pool_sol = lamports(&svm, &pool);
    refused_with(send(&mut svm, spend(token_recipient, fifth, TOKEN_PAID)), 7, "a token's note taken out as SOL");
    assert_eq!(lamports(&svm, &pool), pool_sol);
    refused_with(
        send(&mut svm, Instruction {
            program_id,
            accounts: token_spend_accounts(token_recipient, fifth, pool_authority, vault22, mint22, SPL_TOKEN_2022_ID),
            data: token_spend_data(fifth, TOKEN_PAID),
        }),
        7, "a token's note taken out as another token",
    );
    refused_with(send(&mut svm, spend_tokens(token_recipient, fifth, TOKEN_PAID + 1)), 7, "more tokens than the proof allows");
    refused_with(send(&mut svm, spend_tokens(strangers_tokens, fifth, TOKEN_PAID)), 7, "tokens to another token account");
    refused_with(
        send(&mut svm, spend_tokens(token_recipient, (fifth.0, fifth.1, fifth.2, fifth.3, fifth.4, fifth.5, fifth.6, fifth.7, fifth.8, strangers_tokens, fifth.10, fifth.11, fifth.12), TOKEN_PAID)),
        7, "the token fee to another token account",
    );
    refused_with(
        send(&mut svm, Instruction {
            program_id,
            accounts: token_spend_accounts(token_recipient, fifth, stranger, vault, token_mint, SPL_TOKEN_ID),
            data: token_spend_data(fifth, TOKEN_PAID),
        }),
        13, "an authority that is not the pool's",
    );
    assert!(!spent(&svm, &fifth_account));

    // 10d. The withdrawal, carried by someone else: 100.25 of the 250.75 to the recipient's token account, a
    //      fee of 0.25 in the token to the carrier's token account, and 150.25 stays in a note.
    let c_token_withdraw = send(&mut svm, spend_tokens(token_recipient, fifth, TOKEN_PAID)).expect("the token withdrawal failed").compute_units_consumed;
    assert!(FIFTH_FEE > 0);
    assert_eq!(TOKEN_PAID + FIFTH_FEE + TOKEN_LEFT, TOKEN_AMOUNT);
    assert_eq!(token_balance(&svm, &token_recipient), TOKEN_PAID);
    assert_eq!(token_balance(&svm, &token_fee_account), FIFTH_FEE);
    assert_eq!(token_balance(&svm, &vault), TOKEN_LEFT);
    assert!(spent(&svm, &fifth_account));
    assert_eq!(root(&svm), ROOT_AFTER_FIFTH);
    refused_with(send(&mut svm, spend_tokens(token_recipient, fifth, TOKEN_PAID)), 8, "the token's note a second time");
    // A note spent as tokens cannot be spent again as SOL either: its nullifier's account is taken.
    refused_with(send(&mut svm, spend(token_recipient, fifth, TOKEN_PAID)), 8, "the token's note again, as SOL");

    // 10e. A private transfer of tokens: the 150.25 is split between two notes, and no token moves.
    let sixth_account = Address::new_from_array(SIXTH_NULLIFIER_ACCOUNT);
    let sixth: Spend = (&SIXTH_A, &SIXTH_B, &SIXTH_C, &SIXTH_NULLIFIER, &SIXTH_OUT1, &SIXTH_OUT2, &SIXTH_ROOT, sixth_account, &SIXTH_NOTES, Address::new_from_array(SIXTH_RELAYER), SIXTH_FEE, SIXTH_EXPIRY, &SIXTH_DATA);
    send(&mut svm, spend_tokens(token_recipient, sixth, 0)).expect("the private transfer of tokens failed");
    assert_eq!(token_balance(&svm, &vault), TOKEN_LEFT, "a private transfer moves no tokens");
    assert_eq!(token_balance(&svm, &token_recipient), TOKEN_PAID);
    assert!(spent(&svm, &sixth_account));
    assert_eq!(root(&svm), ROOT_AFTER_SIXTH);

    // 10f. The second token, deposited into the ring: 77 of it. The pool takes its note only through the
    //      ring, which passes the pool's nine accounts on as they came and adds its authority.
    send(&mut svm, deposit_tokens(SPL_TOKEN_2022_ID, holder22, vault22, mint22, TOKEN22_AMOUNT, &TOKEN22_OWNER, &TOKEN22_NOTE, &RING)).expect("the deposit of the second token failed");
    assert_eq!(token_balance(&svm, &vault22), TOKEN22_AMOUNT);
    assert_eq!(root(&svm), ROOT_AFTER_TOKEN22_DEPOSIT);
    let seventh_account = Address::new_from_array(SEVENTH_NULLIFIER_ACCOUNT);
    let seventh: Spend = (&SEVENTH_A, &SEVENTH_B, &SEVENTH_C, &SEVENTH_NULLIFIER, &SEVENTH_OUT1, &SEVENTH_OUT2, &SEVENTH_ROOT, seventh_account, &SEVENTH_NOTES, Address::new_from_array(SEVENTH_RELAYER), SEVENTH_FEE, SEVENTH_EXPIRY, &SEVENTH_DATA);
    let seventh_accounts = || token_spend_accounts(recipient22, seventh, pool_authority, vault22, mint22, SPL_TOKEN_2022_ID);
    refused_with(
        send(&mut svm, Instruction { program_id, accounts: seventh_accounts(), data: token_spend_data(seventh, TOKEN22_AMOUNT) }),
        7, "a ringed token note with no ring",
    );
    let c_ring_token_spend = send(&mut svm, ring_call(config, authority, program_id, seventh_accounts(), token_spend_data(seventh, TOKEN22_AMOUNT)))
        .expect("the spend of tokens through the ring failed").compute_units_consumed;
    assert_eq!(token_balance(&svm, &recipient22), TOKEN22_AMOUNT);
    assert_eq!(token_balance(&svm, &vault22), 0);
    assert!(spent(&svm, &seventh_account));
    assert_eq!(root(&svm), ROOT_AFTER_SEVENTH);
    // SOL in the pool is what it was before the tokens came.
    assert_eq!(lamports(&svm, &pool), pool_sol);

    // 11. Joins. The holder kept a note of 6.89 SOL in step 7. A deposit of 3.11 SOL to the same address
    //     makes another. One spend takes both and pays out 10 SOL, which neither holds alone.
    send(&mut svm, deposit(payer.pubkey(), true, JOIN_AMOUNT, &JOIN_OWNER, &JOIN_NOTE)).expect("the deposit to be joined failed");
    assert_eq!(root(&svm), ROOT_AFTER_JOIN_DEPOSIT);
    assert_eq!(EIGHTH_ROOT, ROOT_AFTER_JOIN_DEPOSIT);
    assert_eq!(JOINED, KEPT + JOIN_AMOUNT);
    let eighth_account = Address::new_from_array(EIGHTH_NULLIFIER_ACCOUNT);
    let eighth_account2 = Address::new_from_array(EIGHTH_NULLIFIER2_ACCOUNT);
    let eighth: Spend = (&EIGHTH_A, &EIGHTH_B, &EIGHTH_C, &EIGHTH_NULLIFIER, &EIGHTH_OUT1, &EIGHTH_OUT2, &EIGHTH_ROOT, eighth_account, &EIGHTH_NOTES, Address::new_from_array(EIGHTH_RELAYER), EIGHTH_FEE, EIGHTH_EXPIRY, &EIGHTH_DATA);
    let join = |to: Address, s: Spend, amount: u64, nullifier2: &[u8; 32], nullifier2_account: Address| Instruction {
        program_id, accounts: join_accounts(to, s, nullifier2_account), data: join_data(s, amount, &NO_RING, nullifier2),
    };
    // 11a. The proof is for both notes. Without the second nullifier it does not fit, nor with another one.
    //      The second note's account must be its nullifier's, and it cannot be the first note again.
    refused_with(send(&mut svm, spend(recipient, eighth, JOINED)), 7, "a join's proof with its second note left out");
    refused_with(send(&mut svm, join(recipient, eighth, JOINED, &FIRST_NULLIFIER, eighth_account2)), 7, "a join's proof with another second nullifier");
    refused_with(send(&mut svm, join(recipient, eighth, JOINED + 1, &EIGHTH_NULLIFIER2, eighth_account2)), 7, "one lamport more than the two notes hold");
    refused_with(send(&mut svm, join(recipient, eighth, JOINED, &EIGHTH_NULLIFIER2, stranger)), 14, "a second account that is no nullifier's");
    assert!(send(&mut svm, join(recipient, eighth, JOINED, &EIGHTH_NULLIFIER, eighth_account)).is_err(), "the same note as both notes of a join");
    assert!(!spent(&svm, &eighth_account) && !spent(&svm, &eighth_account2), "a refused join marks no nullifier");
    assert_eq!(root(&svm), ROOT_AFTER_JOIN_DEPOSIT);

    // 11b. The join: 10 SOL to the recipient, and both nullifiers' accounts are the program's.
    let recipient_joined = lamports(&svm, &recipient);
    let pool_joined = lamports(&svm, &pool);
    let c_join = send(&mut svm, join(recipient, eighth, JOINED, &EIGHTH_NULLIFIER2, eighth_account2)).expect("the join failed").compute_units_consumed;
    assert_eq!(lamports(&svm, &recipient), recipient_joined + JOINED);
    assert_eq!(lamports(&svm, &pool), pool_joined - JOINED);
    assert!(spent(&svm, &eighth_account) && spent(&svm, &eighth_account2), "both notes are spent");
    assert_eq!(root(&svm), ROOT_AFTER_EIGHTH);

    // 11c. Neither note can be spent again, in either place. The second note's account as the note of a
    //      spend is refused (error 8), and so is a spent note's account as the second note of a join. The
    //      first place there is an account nothing has claimed, so the refusal is the second's.
    refused_with(send(&mut svm, join(recipient, eighth, JOINED, &EIGHTH_NULLIFIER2, eighth_account2)), 8, "the join a second time");
    let second_alone: Spend = (eighth.0, eighth.1, eighth.2, &EIGHTH_NULLIFIER2, eighth.4, eighth.5, eighth.6, eighth_account2, eighth.8, eighth.9, eighth.10, eighth.11, eighth.12);
    refused_with(send(&mut svm, spend(recipient, second_alone, JOIN_AMOUNT)), 8, "the second note of a join, spent again alone");
    let unclaimed = Address::new_unique();
    svm.set_account(unclaimed, Account { lamports: 1_000_000, data: vec![], owner: SYSTEM_PROGRAM_ID, ..Default::default() }).unwrap();
    let onto_spent: Spend = (eighth.0, eighth.1, eighth.2, eighth.3, eighth.4, eighth.5, eighth.6, unclaimed, eighth.8, eighth.9, eighth.10, eighth.11, eighth.12);
    refused_with(send(&mut svm, join(recipient, onto_spent, JOINED, &EIGHTH_NULLIFIER, eighth_account)), 8, "a spent note as the second note of a join");
    assert_eq!(lamports(&svm, &recipient), recipient_joined + JOINED);

    // 11d. A join of tokens: the two notes of step 10e, 50.25 and 100, paid out together.
    let ninth_account = Address::new_from_array(NINTH_NULLIFIER_ACCOUNT);
    let ninth_account2 = Address::new_from_array(NINTH_NULLIFIER2_ACCOUNT);
    let ninth: Spend = (&NINTH_A, &NINTH_B, &NINTH_C, &NINTH_NULLIFIER, &NINTH_OUT1, &NINTH_OUT2, &NINTH_ROOT, ninth_account, &NINTH_NOTES, Address::new_from_array(NINTH_RELAYER), NINTH_FEE, NINTH_EXPIRY, &NINTH_DATA);
    let join_tokens = |amount: u64, nullifier2: &[u8; 32], nullifier2_account: Address| {
        let mut data = join_data(ninth, amount, &NO_RING, nullifier2);
        data[0] = 4;
        Instruction {
            program_id,
            accounts: token_join_accounts(token_recipient, ninth, nullifier2_account, pool_authority, vault, token_mint, SPL_TOKEN_ID),
            data,
        }
    };
    refused_with(send(&mut svm, spend_tokens(token_recipient, ninth, TOKEN_LEFT)), 7, "a join of tokens with its second note left out");
    let c_token_join = send(&mut svm, join_tokens(TOKEN_LEFT, &NINTH_NULLIFIER2, ninth_account2)).expect("the join of tokens failed").compute_units_consumed;
    assert_eq!(token_balance(&svm, &token_recipient), TOKEN_AMOUNT - FIFTH_FEE);
    assert_eq!(token_balance(&svm, &vault), 0);
    assert!(spent(&svm, &ninth_account) && spent(&svm, &ninth_account2));
    assert_eq!(root(&svm), ROOT_AFTER_NINTH);
    refused_with(send(&mut svm, join_tokens(TOKEN_LEFT, &NINTH_NULLIFIER2, ninth_account2)), 8, "the join of tokens a second time");

    println!(
        "[PASS] ShieldedPool | .so = {:>6} B | CUs: init={}, deposit={}, withdraw={}, transfer={}, token deposit={}, token withdraw={}, join={}, token join={}, carried for a fee={} (SOL and tokens, any amount, joins, private transfers, rings, fees, an account a nullifier, last 32 roots, 20-level Poseidon tree + Groth16)",
        so.len(), c_init, c_deposit, c_withdraw, c_transfer, c_token_deposit, c_token_withdraw, c_join, c_token_join, c_relayed
    );
    println!(
        "[PASS] TimelockRing | .so = {:>6} B | CUs: init={}, spend through the ring={}, token spend through the ring={} (a ring's notes move only when its authority signs, from its slot on)",
        ring_so.len(), c_ring_init, c_ring_spend, c_ring_token_spend
    );

    // 12. An allow-list ring. Its notes name a member, a wallet, as their data: the hash of the wallet's
    //     address. Members sign, so their addresses have keys: test keys, each of a seed of 32 equal bytes,
    //     which is how scripts/zk-fixtures made the addresses the proofs name.
    const ALLOW_CONFIG_LEN: usize = 376;
    let allow_so = load_so("allowlist_ring.so");
    let allow_id = Address::new_from_array(ALLOW_PROGRAM_ID);
    let allow_config = Address::new_from_array(ALLOW_CONFIG);
    let allow_authority = Address::new_from_array(ALLOW_AUTHORITY);
    assert_eq!(
        Address::find_program_address(&[b"ring", allow_config.as_ref()], &allow_id), (allow_authority, ALLOW_BUMP),
        "the allow-list ring's authority is the program address of its seeds"
    );
    let (alice, bob, carol) = (Keypair::new_from_array([0xa1; 32]), Keypair::new_from_array([0xb0; 32]), Keypair::new_from_array([0xc0; 32]));
    assert_eq!(alice.pubkey().to_bytes(), ALICE_ADDRESS);
    assert_eq!(bob.pubkey().to_bytes(), BOB_ADDRESS);
    assert_eq!(carol.pubkey().to_bytes(), CAROL_ADDRESS);
    let admin = Keypair::new();
    svm.add_program(allow_id, &allow_so).unwrap();
    svm.set_account(allow_config, Account {
        lamports: 5_000_000, data: vec![0u8; ALLOW_CONFIG_LEN], owner: allow_id, ..Default::default()
    }).unwrap();
    // The admin's instructions: init with the pool's address, and add or remove a member by address.
    let allow_admin = |op: u8, signer: Address, about: &[u8; 32]| Instruction {
        program_id: allow_id,
        accounts: vec![AccountMeta::new(allow_config, false), AccountMeta::new_readonly(signer, true)],
        data: [&[op][..], &about[..]].concat(),
    };
    // A spend through the ring: its three accounts, the member, who signs, then the pool's own accounts.
    let allow_call = |member: Address, s: Spend, amount: u64, out_ring: &[u8; 32]| Instruction {
        program_id: allow_id,
        accounts: [
            vec![
                AccountMeta::new_readonly(allow_config, false),
                AccountMeta::new_readonly(allow_authority, false),
                AccountMeta::new_readonly(program_id, false),
                AccountMeta::new_readonly(member, true),
            ],
            spend_accounts(recipient, s),
        ].concat(),
        data: spend_data(s, amount, out_ring),
    };
    let send_as = |svm: &mut LiteSVM, signer: &Keypair, ix: Instruction| {
        svm.expire_blockhash();
        send_ix(svm, &payer, &[signer], ix)
    };
    let allow_refused_with = |result: litesvm::types::TransactionResult, error: &str, what: &str| {
        let failed = result.err().unwrap_or_else(|| panic!("AllowlistRing accepted {what}"));
        assert!(
            format!("{:?}", failed.err).contains(error),
            "AllowlistRing refused {what} with {:?}, expected {error}", failed.err
        );
    };
    let allow_field = |svm: &LiteSVM, from: usize| svm.get_account(&allow_config).unwrap().data[from..from + 32].to_vec();
    let allow_members = |svm: &LiteSVM| u64::from_le_bytes(svm.get_account(&allow_config).unwrap().data[112..120].try_into().unwrap());

    // 12a. The config is written once, by its admin. The ring works out its own authority, and the ring it
    //      keeps is the one the proofs were made for. Only the admin changes the list.
    let c_allow_init = send_as(&mut svm, &admin, allow_admin(0, admin.pubkey(), &PROGRAM_ID)).expect("the allow-list ring's init failed").compute_units_consumed;
    assert_eq!(allow_field(&svm, 80), ALLOW_RING, "the ring the config keeps");
    allow_refused_with(send_as(&mut svm, &admin, allow_admin(0, admin.pubkey(), &PROGRAM_ID)), "AccountAlreadyInitialized", "a second init");
    allow_refused_with(send_as(&mut svm, &carol, allow_admin(1, carol.pubkey(), &CAROL_ADDRESS)), "MissingRequiredSignature", "a member added by someone who is not the admin");
    let c_allow_add = send_as(&mut svm, &admin, allow_admin(1, admin.pubkey(), &ALICE_ADDRESS)).expect("adding Alice failed").compute_units_consumed;
    send_as(&mut svm, &admin, allow_admin(1, admin.pubkey(), &BOB_ADDRESS)).expect("adding Bob failed");
    allow_refused_with(send_as(&mut svm, &admin, allow_admin(1, admin.pubkey(), &ALICE_ADDRESS)), "Custom(34)", "a member added twice");
    allow_refused_with(send_as(&mut svm, &admin, allow_admin(3, admin.pubkey(), &CAROL_ADDRESS)), "Custom(30)", "the removal of someone who is not a member");
    assert_eq!(allow_members(&svm), 2);
    // A member's entry in the list is the data the notes carry: the hash of the member's address.
    assert_eq!(allow_field(&svm, 120), MEMBER_DATA, "Alice's entry is the data of her note");

    // 12b. Someone deposits 6 SOL into the ring for Alice. Anyone can: the ring and the data are values in
    //      the leaf. What the ring decides is who moves the note.
    let pool_allow = lamports(&svm, &pool);
    send(&mut svm, deposit_carrying(payer.pubkey(), true, MEMBER_AMOUNT, &MEMBER_OWNER, &MEMBER_NOTE, &ALLOW_RING, &MEMBER_DATA)).expect("the deposit into the allow-list ring failed");
    assert_eq!(root(&svm), ROOT_AFTER_MEMBER_DEPOSIT);
    assert_eq!(TENTH_ROOT, ROOT_AFTER_MEMBER_DEPOSIT);

    // 12c. Alice pays Bob 2.5 SOL inside the ring. The proof is good, and the pool does not take it without
    //      the ring. The ring does not sign for Carol, who is not a member (its error 30), nor for Bob, who
    //      is a member and not the one the note names (31). The timelock ring is another ring: its signature
    //      does not fit the proof.
    let tenth_account = Address::new_from_array(TENTH_NULLIFIER_ACCOUNT);
    let tenth: Spend = (&TENTH_A, &TENTH_B, &TENTH_C, &TENTH_NULLIFIER, &TENTH_OUT1, &TENTH_OUT2, &TENTH_ROOT, tenth_account, &TENTH_NOTES, Address::new_from_array(TENTH_RELAYER), TENTH_FEE, TENTH_EXPIRY, &TENTH_DATA);
    refused_with(
        send(&mut svm, Instruction { program_id, accounts: spend_accounts(recipient, tenth), data: spend_data(tenth, 0, &ALLOW_RING) }),
        7, "a member's note with no ring",
    );
    allow_refused_with(send_as(&mut svm, &carol, allow_call(carol.pubkey(), tenth, 0, &ALLOW_RING)), "Custom(30)", "a spend signed by someone who is not a member");
    allow_refused_with(send_as(&mut svm, &bob, allow_call(bob.pubkey(), tenth, 0, &ALLOW_RING)), "Custom(31)", "a member spending another member's note");
    ring_refused_with(
        send(&mut svm, ring_call(config, authority, program_id, spend_accounts(recipient, tenth), spend_data(tenth, 0, &ALLOW_RING))),
        "Custom(7)", "the allow-list ring's note through the timelock ring",
    );
    // Alice's proof that pays Carol inside the ring is a good proof too. Carol is not on the list, and the
    // ring refuses it (30). Changing the data the instruction shows does not help: the proof is bound to it.
    let twelfth_account = Address::new_from_array(TWELFTH_NULLIFIER_ACCOUNT);
    let twelfth: Spend = (&TWELFTH_A, &TWELFTH_B, &TWELFTH_C, &TWELFTH_NULLIFIER, &TWELFTH_OUT1, &TWELFTH_OUT2, &TWELFTH_ROOT, twelfth_account, &TWELFTH_NOTES, Address::new_from_array(TWELFTH_RELAYER), TWELFTH_FEE, TWELFTH_EXPIRY, &TWELFTH_DATA);
    assert_eq!(TWELFTH_DATA[..32], MEMBER_DATA, "the twelfth spend is of Alice's note");
    assert!(!spent(&svm, &tenth_account));
    assert_eq!(root(&svm), ROOT_AFTER_MEMBER_DEPOSIT);

    // 12d. Alice signs, and the ring does. No lamport leaves the pool: who paid whom is in the open, and
    //      how much is not.
    let c_allow_spend = send_as(&mut svm, &alice, allow_call(alice.pubkey(), tenth, 0, &ALLOW_RING)).expect("Alice's payment to Bob failed").compute_units_consumed;
    assert_eq!(lamports(&svm, &pool), pool_allow + MEMBER_AMOUNT);
    assert!(spent(&svm, &tenth_account));
    assert_eq!(root(&svm), ROOT_AFTER_TENTH);
    assert_eq!(TWELFTH_ROOT, ROOT_AFTER_TENTH);
    allow_refused_with(send_as(&mut svm, &alice, allow_call(alice.pubkey(), twelfth, 0, &ALLOW_RING)), "Custom(30)", "a payment inside the ring to someone who is not a member");
    let mut renamed = TWELFTH_DATA;
    renamed[32..64].copy_from_slice(&TENTH_DATA[32..64]);
    let twelfth_renamed: Spend = (twelfth.0, twelfth.1, twelfth.2, twelfth.3, twelfth.4, twelfth.5, twelfth.6, twelfth.7, twelfth.8, twelfth.9, twelfth.10, twelfth.11, &renamed);
    allow_refused_with(send_as(&mut svm, &alice, allow_call(alice.pubkey(), twelfth_renamed, 0, &ALLOW_RING)), "Custom(7)", "that payment with a member's name put on it");
    assert!(!spent(&svm, &twelfth_account));

    // 12e. Bob takes his 2.5 SOL out of the ring. Taken off the list, he cannot (30). Put back, he can.
    let eleventh_account = Address::new_from_array(ELEVENTH_NULLIFIER_ACCOUNT);
    let eleventh: Spend = (&ELEVENTH_A, &ELEVENTH_B, &ELEVENTH_C, &ELEVENTH_NULLIFIER, &ELEVENTH_OUT1, &ELEVENTH_OUT2, &ELEVENTH_ROOT, eleventh_account, &ELEVENTH_NOTES, Address::new_from_array(ELEVENTH_RELAYER), ELEVENTH_FEE, ELEVENTH_EXPIRY, &ELEVENTH_DATA);
    assert_eq!(ELEVENTH_ROOT, ROOT_AFTER_TENTH);
    send_as(&mut svm, &admin, allow_admin(3, admin.pubkey(), &BOB_ADDRESS)).expect("removing Bob failed");
    assert_eq!(allow_members(&svm), 1);
    allow_refused_with(send_as(&mut svm, &bob, allow_call(bob.pubkey(), eleventh, MEMBER_PAID, &NO_RING)), "Custom(30)", "a spend by a member taken off the list");
    send_as(&mut svm, &admin, allow_admin(1, admin.pubkey(), &BOB_ADDRESS)).expect("adding Bob back failed");
    // Out of this ring means into no ring: into the timelock ring is refused (32).
    allow_refused_with(send_as(&mut svm, &bob, allow_call(bob.pubkey(), eleventh, MEMBER_PAID, &RING)), "Custom(32)", "new notes in another ring");
    let recipient_allow = lamports(&svm, &recipient);
    send_as(&mut svm, &bob, allow_call(bob.pubkey(), eleventh, MEMBER_PAID, &NO_RING)).expect("Bob's withdrawal failed");
    assert_eq!(lamports(&svm, &recipient), recipient_allow + MEMBER_PAID);
    assert_eq!(lamports(&svm, &pool), pool_allow + MEMBER_AMOUNT - MEMBER_PAID);
    assert!(spent(&svm, &eleventh_account));
    assert_eq!(root(&svm), ROOT_AFTER_ELEVENTH);

    println!(
        "[PASS] AllowlistRing| .so = {:>6} B | CUs: init={}, add={}, spend through the ring={} (a ring's notes name a member, and move only when that member signs and is on the list)",
        allow_so.len(), c_allow_init, c_allow_add, c_allow_spend
    );
}

fn test_amm() {
    let so = load_so("amm.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let user = Keypair::new();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).expect("failed to load amm.so");
    svm.airdrop(&payer.pubkey(), 5_000_000_000).unwrap();
    svm.airdrop(&user.pubkey(), 1_000_000_000).unwrap();

    let pool_addr = Address::new_unique();
    let (pda_auth, bump) = Address::find_program_address(&[b"pool", pool_addr.as_ref()], &program_id);
    svm.set_account(pool_addr, Account {
        lamports: 10_000_000, data: vec![0u8; 120], owner: program_id, ..Default::default()
    }).unwrap();

    // Token A = classic SPL Token (6 decimals), Token B = SPL Token-2022 (9 decimals)!
    let mint_a = create_mint(&mut svm, &payer, SPL_TOKEN_ID, payer.pubkey(), 6);
    let mint_b = create_mint(&mut svm, &payer, SPL_TOKEN_2022_ID, payer.pubkey(), 9);
    let vault_a = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, mint_a, pda_auth);
    let vault_b = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint_b, pda_auth);
    let user_a = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, mint_a, user.pubkey());
    let user_b = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint_b, user.pubkey());
    mint_tokens(&mut svm, &payer, SPL_TOKEN_ID, mint_a, user_a, &payer, 2_000_000);
    mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, mint_b, user_b, &payer, 2_000_000);

    // 1. InitPool (fee = 30 bps = 0.30%)
    let mut init_data = vec![0u8, bump, 6, 9];
    init_data.extend_from_slice(&30u16.to_le_bytes());
    let m_init = send_ix(&mut svm, &payer, &[], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pool_addr, false),
            AccountMeta::new_readonly(vault_a, false),
            AccountMeta::new_readonly(vault_b, false),
        ],
        data: init_data,
    }).expect("AMM InitPool failed");

    // 2. AddLiquidity: 1_000_000 SPL Token A + 1_000_000 Token-2022 B -> LP = isqrt(10^12) = 1_000_000
    let mut add_data = vec![1u8];
    add_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    add_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    add_data.extend_from_slice(&999_999u64.to_le_bytes());
    let m_add = send_ix(&mut svm, &payer, &[&user], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(user.pubkey(), true),
            AccountMeta::new(pool_addr, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new_readonly(mint_b, false),
            AccountMeta::new(vault_a, false),
            AccountMeta::new(vault_b, false),
            AccountMeta::new(user_a, false),
            AccountMeta::new(user_b, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: add_data,
    }).expect("AMM AddLiquidity failed");
    assert_eq!(token_balance(&svm, &vault_a), 1_000_000);
    assert_eq!(token_balance(&svm, &vault_b), 1_000_000);

    // 3. SwapExactIn: 100_000 SPL Token A -> SPL Token-2022 B!
    // Expected: amtAfterFee = 100_000 * 9970 / 10000 = 99_700; out = 99_700 * 1_000_000 / 1_099_700 = 90_661
    let mut swap_data = vec![2u8, 0u8]; // dir 0 = A -> B
    swap_data.extend_from_slice(&100_000u64.to_le_bytes());
    swap_data.extend_from_slice(&90_000u64.to_le_bytes());
    let m_swap = send_ix(&mut svm, &payer, &[&user], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(user.pubkey(), true),
            AccountMeta::new(pool_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new_readonly(mint_b, false),
            AccountMeta::new(vault_a, false),
            AccountMeta::new(vault_b, false),
            AccountMeta::new(user_a, false),
            AccountMeta::new(user_b, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: swap_data,
    }).expect("AMM SwapExactIn failed");
    assert_eq!(token_balance(&svm, &vault_a), 1_100_000);
    assert_eq!(token_balance(&svm, &vault_b), 1_000_000 - 90_661);
    assert_eq!(token_balance(&svm, &user_b), 1_000_000 + 90_661);

    // 4. RemoveLiquidity: burn 500_000 LP (50% of pool)
    let mut rem_data = vec![3u8];
    rem_data.extend_from_slice(&500_000u64.to_le_bytes());
    rem_data.extend_from_slice(&500_000u64.to_le_bytes());
    rem_data.extend_from_slice(&450_000u64.to_le_bytes());
    let m_rem = send_ix(&mut svm, &payer, &[&user], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(user.pubkey(), true),
            AccountMeta::new(pool_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new_readonly(mint_b, false),
            AccountMeta::new(vault_a, false),
            AccountMeta::new(vault_b, false),
            AccountMeta::new(user_a, false),
            AccountMeta::new(user_b, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: rem_data,
    }).expect("AMM RemoveLiquidity failed");
    assert_eq!(token_balance(&svm, &vault_a), 550_000);

    println!(
        "[PASS] AMM (SPL+2022)| .so = {:>6} B | CUs: init={}, addLiq={}, swap={}, remLiq={}",
        so.len(),
        m_init.compute_units_consumed,
        m_add.compute_units_consumed,
        m_swap.compute_units_consumed,
        m_rem.compute_units_consumed
    );
}

/// Test Collateralized Lending Protocol (SPL Token Collateral + Token-2022 Debt + Clock Interest + Liquidation)!
fn test_lending() {
    let so = load_so("lending.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let borrower = Keypair::new();
    let liquidator = Keypair::new();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).expect("failed to load lending.so");
    svm.airdrop(&payer.pubkey(), 5_000_000_000).unwrap();

    let mut clk = svm.get_sysvar::<Clock>();
    clk.slot = 1000;
    svm.set_sysvar::<Clock>(&clk);

    let market_addr = Address::new_unique();
    let obl_addr = Address::new_unique();
    let (pda_auth, bump) = Address::find_program_address(&[b"lend", market_addr.as_ref()], &program_id);
    svm.set_account(market_addr, Account {
        lamports: 10_000_000, data: vec![0u8; 128], owner: program_id, ..Default::default()
    }).unwrap();
    svm.set_account(obl_addr, Account {
        lamports: 10_000_000, data: vec![0u8; 64], owner: program_id, ..Default::default()
    }).unwrap();

    // Collateral = SPL Token (6 dec), Debt = Token-2022 (6 dec)
    let col_mint = create_mint(&mut svm, &payer, SPL_TOKEN_ID, payer.pubkey(), 6);
    let debt_mint = create_mint(&mut svm, &payer, SPL_TOKEN_2022_ID, payer.pubkey(), 6);
    let col_vault = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, col_mint, pda_auth);
    let debt_vault = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, pda_auth);
    let bor_col = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, col_mint, borrower.pubkey());
    let bor_debt = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, borrower.pubkey());
    let liq_col = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, col_mint, liquidator.pubkey());
    let liq_debt = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, liquidator.pubkey());

    mint_tokens(&mut svm, &payer, SPL_TOKEN_ID, col_mint, bor_col, &payer, 1_000_000);
    mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, debt_vault, &payer, 5_000_000);
    mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, liq_debt, &payer, 1_000_000);

    // 1. InitMarket: maxLTV = 7500 (75%), liqBonus = 500 (5%), rate = 1_000_000/slot (0.1%/slot for fast test), price = 2_000_000 (2.0 debt/col)
    let mut init_data = vec![0u8, bump, 6, 6];
    init_data.extend_from_slice(&7500u16.to_le_bytes());
    init_data.extend_from_slice(&500u16.to_le_bytes());
    init_data.extend_from_slice(&1_000_000u64.to_le_bytes()); // 0.1% per slot
    init_data.extend_from_slice(&2_000_000u64.to_le_bytes()); // price = 2.0
    let m_init = send_ix(&mut svm, &payer, &[], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(market_addr, false),
            AccountMeta::new_readonly(col_vault, false),
            AccountMeta::new_readonly(debt_vault, false),
        ],
        data: init_data,
    }).expect("Lending InitMarket failed");

    // 2. Deposit 100_000 collateral (value = 200_000 debt, max borrow @ 75% LTV = 150_000)
    let mut dep_data = vec![1u8];
    dep_data.extend_from_slice(&100_000u64.to_le_bytes());
    let m_dep = send_ix(&mut svm, &payer, &[&borrower], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(borrower.pubkey(), true),
            AccountMeta::new(market_addr, false),
            AccountMeta::new(obl_addr, false),
            AccountMeta::new_readonly(col_mint, false),
            AccountMeta::new(col_vault, false),
            AccountMeta::new(bor_col, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
        ],
        data: dep_data,
    }).expect("Lending Deposit failed");

    // 3. Over-borrow (160_000 > 150_000 max LTV) MUST FAIL!
    let mut bad_bor = vec![2u8];
    bad_bor.extend_from_slice(&160_000u64.to_le_bytes());
    assert!(send_ix(&mut svm, &payer, &[&borrower], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(borrower.pubkey(), true),
            AccountMeta::new(market_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new(obl_addr, false),
            AccountMeta::new_readonly(debt_mint, false),
            AccountMeta::new(debt_vault, false),
            AccountMeta::new(bor_debt, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: bad_bor,
    }).is_err(), "borrow exceeding max LTV must be rejected");

    // 4. Valid Borrow 140_000 Token-2022 debt
    let mut bor_data = vec![2u8];
    bor_data.extend_from_slice(&140_000u64.to_le_bytes());
    let m_bor = send_ix(&mut svm, &payer, &[&borrower], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(borrower.pubkey(), true),
            AccountMeta::new(market_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new(obl_addr, false),
            AccountMeta::new_readonly(debt_mint, false),
            AccountMeta::new(debt_vault, false),
            AccountMeta::new(bor_debt, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: bor_data,
    }).expect("Lending Borrow failed");
    assert_eq!(token_balance(&svm, &bor_debt), 140_000);

    // 5. Advance Clock by 100 slots -> +10% interest -> debt accrues to 154_000 (> 150_000 max LTV -> liquidatable!)
    clk.slot = 1100;
    svm.set_sysvar::<Clock>(&clk);
    let mut liq_data = vec![4u8];
    liq_data.extend_from_slice(&50_000u64.to_le_bytes());
    let m_liq = send_ix(&mut svm, &payer, &[&liquidator], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(liquidator.pubkey(), true),
            AccountMeta::new(market_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new(obl_addr, false),
            AccountMeta::new_readonly(debt_mint, false),
            AccountMeta::new_readonly(col_mint, false),
            AccountMeta::new(debt_vault, false),
            AccountMeta::new(col_vault, false),
            AccountMeta::new(liq_debt, false),
            AccountMeta::new(liq_col, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
            AccountMeta::new_readonly(SPL_TOKEN_ID, false),
        ],
        data: liq_data,
    }).expect("Lending Liquidate failed");
    // 50_000 debt * 1.05 bonus / 2.0 price = 26_250 collateral seized!
    assert_eq!(token_balance(&svm, &liq_col), 26_250);

    // 6. Repay remaining 104_000 debt
    let mut rep_data = vec![3u8];
    rep_data.extend_from_slice(&104_000u64.to_le_bytes());
    let m_rep = send_ix(&mut svm, &payer, &[&borrower], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(borrower.pubkey(), true),
            AccountMeta::new(market_addr, false),
            AccountMeta::new(obl_addr, false),
            AccountMeta::new_readonly(debt_mint, false),
            AccountMeta::new(debt_vault, false),
            AccountMeta::new(bor_debt, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: rep_data,
    }).expect("Lending Repay failed");
    assert_eq!(u64::from_le_bytes(svm.get_account(&obl_addr).unwrap().data[40..48].try_into().unwrap()), 0);

    println!(
        "[PASS] Lending      | .so = {:>6} B | CUs: init={}, dep={}, bor={}, liq={}, rep={}",
        so.len(),
        m_init.compute_units_consumed,
        m_dep.compute_units_consumed,
        m_bor.compute_units_consumed,
        m_liq.compute_units_consumed,
        m_rep.compute_units_consumed
    );
}

/// Test NFT Dutch Auction (Token-2022 1-of-1 NFT + Clock linear decay + System SOL CPI)!
fn test_dutch_auction() {
    let so = load_so("dutch_auction.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let seller = Keypair::new();
    let buyer = Keypair::new();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).expect("failed to load dutch_auction.so");
    svm.airdrop(&payer.pubkey(), 5_000_000_000).unwrap();
    svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
    svm.airdrop(&buyer.pubkey(), 5_000_000_000).unwrap();

    let auction_addr = Address::new_unique();
    let (pda_auth, bump) = Address::find_program_address(&[b"auct", auction_addr.as_ref()], &program_id);
    svm.set_account(auction_addr, Account {
        lamports: 10_000_000, data: vec![0u8; 144], owner: program_id, ..Default::default()
    }).unwrap();

    // Create 1-of-1 Token-2022 NFT (decimals = 0, supply = 1)
    let nft_mint = create_mint(&mut svm, &payer, SPL_TOKEN_2022_ID, payer.pubkey(), 0);
    let seller_nft = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, nft_mint, seller.pubkey());
    let escrow_nft = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, nft_mint, pda_auth);
    let buyer_nft = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, nft_mint, buyer.pubkey());
    mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, nft_mint, seller_nft, &payer, 1);

    // 1. CreateAuction: startPrice = 1_000_000_000 (1 SOL), reservePrice = 200_000_000 (0.2 SOL), slots [100, 500]
    let mut create_data = vec![0u8, bump, 0];
    create_data.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    create_data.extend_from_slice(&200_000_000u64.to_le_bytes());
    create_data.extend_from_slice(&100u64.to_le_bytes());
    create_data.extend_from_slice(&500u64.to_le_bytes());
    let m_create = send_ix(&mut svm, &payer, &[&seller], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(seller.pubkey(), true),
            AccountMeta::new(auction_addr, false),
            AccountMeta::new_readonly(nft_mint, false),
            AccountMeta::new(seller_nft, false),
            AccountMeta::new(escrow_nft, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: create_data,
    }).expect("Auction Create failed");
    assert_eq!(token_balance(&svm, &escrow_nft), 1);

    // 2. Advance Clock to slot 300 (exact midpoint of [100, 500] -> price = 600_000_000 lamports!)
    let mut clk = svm.get_sysvar::<Clock>();
    clk.slot = 300;
    svm.set_sysvar::<Clock>(&clk);

    let seller_before = svm.get_account(&seller.pubkey()).unwrap().lamports;
    let mut buy_data = vec![1u8];
    buy_data.extend_from_slice(&650_000_000u64.to_le_bytes()); // maxPrice >= 600M
    let m_buy = send_ix(&mut svm, &payer, &[&buyer], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(buyer.pubkey(), true),
            AccountMeta::new(seller.pubkey(), false),
            AccountMeta::new(auction_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new_readonly(nft_mint, false),
            AccountMeta::new(escrow_nft, false),
            AccountMeta::new(buyer_nft, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: buy_data,
    }).expect("Auction BuyNow failed");

    assert_eq!(token_balance(&svm, &buyer_nft), 1, "buyer must receive NFT");
    assert_eq!(token_balance(&svm, &escrow_nft), 0);
    assert_eq!(svm.get_account(&seller.pubkey()).unwrap().lamports - seller_before, 600_000_000);
    let settled = u64::from_le_bytes(svm.get_account(&auction_addr).unwrap().data[136..144].try_into().unwrap());
    assert_eq!(settled, 600_000_000);

    println!(
        "[PASS] DutchAuction | .so = {:>6} B | CUs: create={}, buyNow={}",
        so.len(), m_create.compute_units_consumed, m_buy.compute_units_consumed
    );
}

/// Test Bonding Curve Token Mint (Token-2022 MintTo + Burn + Zero-CPI SOL refund)!
fn test_bonding_curve() {
    let so = load_so("bonding_curve.so");
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let trader = Keypair::new();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).expect("failed to load bonding_curve.so");
    svm.airdrop(&payer.pubkey(), 5_000_000_000).unwrap();
    svm.airdrop(&trader.pubkey(), 5_000_000_000).unwrap();

    let curve_addr = Address::new_unique();
    let (pda_auth, bump) = Address::find_program_address(&[b"curv", curve_addr.as_ref()], &program_id);
    svm.set_account(curve_addr, Account {
        lamports: 10_000_000, data: vec![0u8; 96], owner: program_id, ..Default::default()
    }).unwrap();

    // Token-2022 mint whose mint_authority IS the bonding curve PDA!
    let mint = create_mint(&mut svm, &payer, SPL_TOKEN_2022_ID, pda_auth, 6);
    let trader_ata = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint, trader.pubkey());

    // 1. InitCurve: vSol = 30 SOL, vTok = 1_000_000_000_000, maxSupply = 800_000_000_000, fee = 100 bps (1%)
    let mut init_data = vec![0u8, bump, 6];
    init_data.extend_from_slice(&30_000_000_000u64.to_le_bytes());
    init_data.extend_from_slice(&1_000_000_000_000u64.to_le_bytes());
    init_data.extend_from_slice(&800_000_000_000u64.to_le_bytes());
    init_data.extend_from_slice(&100u64.to_le_bytes());
    let m_init = send_ix(&mut svm, &payer, &[], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(curve_addr, false),
            AccountMeta::new_readonly(mint, false),
        ],
        data: init_data,
    }).expect("Curve Init failed");

    // 2. Buy with 1_000_000_000 lamports (1 SOL -> 1% fee = 10M, net = 990M)
    // Expected tokensOut = 990_000_000 * 1_000_000_000_000 / 30_990_000_000 = 31_945_788_964 (uses 128-bit mulDiv64!)
    let mut buy_data = vec![1u8];
    buy_data.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    buy_data.extend_from_slice(&30_000_000_000u64.to_le_bytes());
    let m_buy = send_ix(&mut svm, &payer, &[&trader], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(trader.pubkey(), true),
            AccountMeta::new(curve_addr, false),
            AccountMeta::new_readonly(pda_auth, false),
            AccountMeta::new(mint, false),
            AccountMeta::new(trader_ata, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: buy_data,
    }).expect("Curve Buy failed");
    let bought = token_balance(&svm, &trader_ata);
    assert_eq!(bought, 31_945_788_964, "exact 128-bit bonding curve mint amount mismatch");

    // 3. Sell half the tokens back (burns Token-2022 + zero-CPI direct lamport payout!)
    let sell_amt = bought / 2;
    let trader_sol_before = svm.get_account(&trader.pubkey()).unwrap().lamports;
    let mut sell_data = vec![2u8];
    sell_data.extend_from_slice(&sell_amt.to_le_bytes());
    sell_data.extend_from_slice(&400_000_000u64.to_le_bytes());
    let m_sell = send_ix(&mut svm, &payer, &[&trader], Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(trader.pubkey(), true),
            AccountMeta::new(curve_addr, false),
            AccountMeta::new(mint, false),
            AccountMeta::new(trader_ata, false),
            AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
        ],
        data: sell_data,
    }).expect("Curve Sell failed");
    let sol_received = svm.get_account(&trader.pubkey()).unwrap().lamports - trader_sol_before;
    assert!(sol_received > 480_000_000 && sol_received < 510_000_000, "unexpected sol refund: {sol_received}");
    assert_eq!(token_balance(&svm, &trader_ata), bought - sell_amt);

    println!(
        "[PASS] BondingCurve | .so = {:>6} B | CUs: init={}, buy={}, sell={}",
        so.len(),
        m_init.compute_units_consumed,
        m_buy.compute_units_consumed,
        m_sell.compute_units_consumed
    );
}

/// Security regression tests across hardened examples:
/// dirty-buffer init zeroing, wrong-owner rejection, exact dataLen enforcement,
/// aliased/self-transfer rejection, and spoofed `noop.so` token/system program rejection!
fn test_security_regressions() {
    let noop_so = load_so("noop.so");
    let lending_so = load_so("lending.so");
    let vault_so = load_so("vault.so");
    let counter_so = load_so("counter.so");

    // 1. Lending: dirty obligation buffer (`oCol = 999_999_999`, `oDebt = 123_456`, `oMagic = 0`)
    //    MUST be cleanly zeroed on first deposit, NOT added onto dirty `oCol`!
    {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let borrower = Keypair::new();
        let program_id = Address::new_unique();
        let fake_tok_prog = Address::new_unique();
        svm.add_program(program_id, &lending_so).unwrap();
        svm.add_program(fake_tok_prog, &noop_so).unwrap();
        svm.airdrop(&payer.pubkey(), 5_000_000_000).unwrap();

        let market_addr = Address::new_unique();
        let obl_addr = Address::new_unique();
        let (pda_auth, bump) = Address::find_program_address(&[b"lend", market_addr.as_ref()], &program_id);
        svm.set_account(market_addr, Account {
            lamports: 10_000_000, data: vec![0u8; 128], owner: program_id, ..Default::default()
        }).unwrap();
        // Dirty 64-byte obligation buffer with huge residual oCol & oDebt (oMagic[56] == 0)
        let mut dirty_obl = vec![0u8; 64];
        dirty_obl[32..40].copy_from_slice(&999_999_999u64.to_le_bytes());
        dirty_obl[40..48].copy_from_slice(&123_456u64.to_le_bytes());
        svm.set_account(obl_addr, Account {
            lamports: 10_000_000, data: dirty_obl, owner: program_id, ..Default::default()
        }).unwrap();

        let col_mint = create_mint(&mut svm, &payer, SPL_TOKEN_ID, payer.pubkey(), 6);
        let debt_mint = create_mint(&mut svm, &payer, SPL_TOKEN_2022_ID, payer.pubkey(), 6);
        let col_vault = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, col_mint, pda_auth);
        let debt_vault = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, pda_auth);
        let bor_col = create_token_account(&mut svm, &payer, SPL_TOKEN_ID, col_mint, borrower.pubkey());
        let bor_debt = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, borrower.pubkey());
        mint_tokens(&mut svm, &payer, SPL_TOKEN_ID, col_mint, bor_col, &payer, 1_000_000);
        mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, debt_mint, debt_vault, &payer, 5_000_000);

        let mut init_data = vec![0u8, bump, 6, 6];
        init_data.extend_from_slice(&7500u16.to_le_bytes());
        init_data.extend_from_slice(&500u16.to_le_bytes());
        init_data.extend_from_slice(&1_000_000u64.to_le_bytes());
        init_data.extend_from_slice(&2_000_000u64.to_le_bytes());
        send_ix(&mut svm, &payer, &[], Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new(market_addr, false),
                AccountMeta::new_readonly(col_vault, false),
                AccountMeta::new_readonly(debt_vault, false),
            ],
            data: init_data,
        }).expect("InitMarket failed");

        // Spoofed executable `noop.so` as token program MUST be rejected!
        let mut dep_data = vec![1u8];
        dep_data.extend_from_slice(&100_000u64.to_le_bytes());
        assert!(send_ix(&mut svm, &payer, &[&borrower], Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(borrower.pubkey(), true),
                AccountMeta::new(market_addr, false),
                AccountMeta::new(obl_addr, false),
                AccountMeta::new_readonly(col_mint, false),
                AccountMeta::new(col_vault, false),
                AccountMeta::new(bor_col, false),
                AccountMeta::new_readonly(fake_tok_prog, false),
            ],
            data: dep_data.clone(),
        }).is_err(), "Lending must reject spoofed noop.so token program");

        // Deposit onto dirty 64B obligation MUST zero residual oCol & oDebt first!
        send_ix(&mut svm, &payer, &[&borrower], Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(borrower.pubkey(), true),
                AccountMeta::new(market_addr, false),
                AccountMeta::new(obl_addr, false),
                AccountMeta::new_readonly(col_mint, false),
                AccountMeta::new(col_vault, false),
                AccountMeta::new(bor_col, false),
                AccountMeta::new_readonly(SPL_TOKEN_ID, false),
            ],
            data: dep_data,
        }).expect("Deposit onto dirty obligation failed");
        let od = svm.get_account(&obl_addr).unwrap().data;
        assert_eq!(u64::from_le_bytes(od[32..40].try_into().unwrap()), 100_000, "dirty oCol must be zeroed");
        assert_eq!(u64::from_le_bytes(od[40..48].try_into().unwrap()), 0, "dirty oDebt must be zeroed");
        assert_eq!(od[56], 2, "oMagic must be set to MAGIC_OBL (2)");

        // Fake non-program-owned obligation passed to Borrow MUST be rejected!
        let fake_obl = Address::new_unique();
        let mut fake_data = vec![0u8; 64];
        fake_data[0..32].copy_from_slice(borrower.pubkey().as_ref());
        fake_data[32..40].copy_from_slice(&999_999_999u64.to_le_bytes());
        fake_data[56] = 2;
        svm.set_account(fake_obl, Account {
            lamports: 10_000_000, data: fake_data, owner: SYSTEM_PROGRAM_ID, ..Default::default()
        }).unwrap();
        let mut bor_data = vec![2u8];
        bor_data.extend_from_slice(&50_000u64.to_le_bytes());
        assert!(send_ix(&mut svm, &payer, &[&borrower], Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(borrower.pubkey(), true),
                AccountMeta::new(market_addr, false),
                AccountMeta::new_readonly(pda_auth, false),
                AccountMeta::new(fake_obl, false),
                AccountMeta::new_readonly(debt_mint, false),
                AccountMeta::new(debt_vault, false),
                AccountMeta::new(bor_debt, false),
                AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
            ],
            data: bor_data,
        }).is_err(), "Lending Borrow must reject non-program-owned obligation");
    }

    // 2. Vault: self-transfer (fromVault == toDest) and wrong-owner vault MUST fail!
    {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let auth = Keypair::new();
        let vault_addr = Address::new_unique();
        let wrong_owner_vault = Address::new_unique();
        let dest_addr = Address::new_unique();
        let program_id = Address::new_unique();
        svm.add_program(program_id, &vault_so).unwrap();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        svm.set_account(vault_addr, Account {
            lamports: 10_000_000, data: auth.pubkey().to_bytes().to_vec(), owner: program_id, ..Default::default()
        }).unwrap();
        svm.set_account(wrong_owner_vault, Account {
            lamports: 10_000_000, data: auth.pubkey().to_bytes().to_vec(), owner: SYSTEM_PROGRAM_ID, ..Default::default()
        }).unwrap();
        svm.set_account(dest_addr, Account {
            lamports: 1_000_000, data: vec![], owner: SYSTEM_PROGRAM_ID, ..Default::default()
        }).unwrap();

        assert!(send_ix(&mut svm, &payer, &[&auth], Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(auth.pubkey(), true),
                AccountMeta::new(vault_addr, false),
                AccountMeta::new(vault_addr, false),
            ],
            data: 1_000_000u64.to_le_bytes().to_vec(),
        }).is_err(), "Vault must reject self-transfer");

        assert!(send_ix(&mut svm, &payer, &[&auth], Instruction {
            program_id,
            accounts: vec![
                AccountMeta::new_readonly(auth.pubkey(), true),
                AccountMeta::new(wrong_owner_vault, false),
                AccountMeta::new(dest_addr, false),
            ],
            data: 1_000_000u64.to_le_bytes().to_vec(),
        }).is_err(), "Vault must reject non-program-owned vault");
    }

    // 3. Counter: wrong owner and oversized account MUST fail!
    {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let program_id = Address::new_unique();
        let wrong_owner = Address::new_unique();
        let oversized = Address::new_unique();
        svm.add_program(program_id, &counter_so).unwrap();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        svm.set_account(wrong_owner, Account {
            lamports: 1_000_000, data: vec![0u8; 8], owner: SYSTEM_PROGRAM_ID, ..Default::default()
        }).unwrap();
        svm.set_account(oversized, Account {
            lamports: 1_000_000, data: vec![0u8; 16], owner: program_id, ..Default::default()
        }).unwrap();
        assert!(send_ix(&mut svm, &payer, &[], Instruction {
            program_id, accounts: vec![AccountMeta::new(wrong_owner, false)], data: vec![1u8],
        }).is_err(), "Counter must reject wrong owner");
        assert!(send_ix(&mut svm, &payer, &[], Instruction {
            program_id, accounts: vec![AccountMeta::new(oversized, false)], data: vec![1u8],
        }).is_err(), "Counter must reject oversized dataLen != 8");
    }

    println!("[PASS] Security     | Dirty-init zeroing, owner pinning, exact-size, self-transfer & noop.so CPI guards verified!");
}

fn test_compiler_optimizations() {
    let so = load_so("compiler_regression.so");
    // Verify constant-length `sol_memset_` calls were fully expanded inline (zero dynamic relocation!)
    assert!(
        !so.windows(b"sol_memset_".len()).any(|w| w == b"sol_memset_"),
        "compiler_regression.so must expand all <=40B memsets inline with 0 sol_memset_ relocs"
    );

    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let out_addr = Address::new_unique();
    let program_id = Address::new_unique();
    svm.add_program(program_id, &so).unwrap();
    svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();

    // Pre-fill account with 0x55 so we verify both written bytes AND untouched sentinel bytes [124..128]
    svm.set_account(out_addr, Account {
        lamports: 1_000_000,
        data: vec![0x55u8; 256],
        owner: program_id,
        ..Default::default()
    }).unwrap();
    let mut clk = svm.get_sysvar::<Clock>();
    clk.slot = 111_222;
    clk.epoch_start_timestamp = 1_700_000_000;
    clk.epoch = 42;
    clk.leader_schedule_epoch = 43;
    clk.unix_timestamp = 1_700_000_999;
    svm.set_sysvar::<Clock>(&clk);

    // Bit-31 sign-extension edge cases + total Nat.sub / div0 / mod0 / shift32 masking:
    //   add32: 0x7FFF_FFFF + 1        = 0x0000_0000_8000_0000
    //   sub32: 0 - 1                  = 0x0000_0000_FFFF_FFFF
    //   mul32: 0x0001_0000 * 0x8000   = 0x0000_0000_8000_0000
    //   u8 range: 200 + 150 + (200 & 0xFF) = 550
    //   Nat.sub: (0 : Nat) - 1 = 0 (saturates, does not wrap!)
    //   UInt64/UInt32 div/mod by 0: 1000 / 0 = 0, 1000 % 0 = 1000 (total, never traps!)
    //   UInt32 shift32 by 33: 3 <<< (33 % 32) = 6 (passes Agave verifier!)
    let mut ix_data = Vec::with_capacity(42);
    ix_data.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    ix_data.extend_from_slice(&1u32.to_le_bytes());
    ix_data.extend_from_slice(&0u32.to_le_bytes());
    ix_data.extend_from_slice(&1u32.to_le_bytes());
    ix_data.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    ix_data.extend_from_slice(&0x0000_8000u32.to_le_bytes());
    ix_data.push(200u8);
    ix_data.push(150u8);
    ix_data.extend_from_slice(&0u64.to_le_bytes()); // natSeed = 0 -> Nat.sub = 0
    ix_data.extend_from_slice(&0u64.to_le_bytes()); // div64In = 0 -> div/mod by 0!

    let meta = send_ix(&mut svm, &payer, &[], Instruction {
        program_id,
        accounts: vec![AccountMeta::new(out_addr, false)],
        data: ix_data,
    }).expect("compiler_regression failed");

    let d = &svm.get_account(&out_addr).unwrap().data;
    assert_eq!(u64::from_le_bytes(d[0..8].try_into().unwrap()), 0x0000_0000_8000_0000, "add32 bit-31 sign-ext bug!");
    assert_eq!(u64::from_le_bytes(d[8..16].try_into().unwrap()), 0x0000_0000_FFFF_FFFF, "sub32 bit-31 sign-ext bug!");
    assert_eq!(u64::from_le_bytes(d[16..24].try_into().unwrap()), 0x0000_0000_8000_0000, "mul32 bit-31 sign-ext bug!");
    assert_eq!(u64::from_le_bytes(d[24..32].try_into().unwrap()), 550, "VRange promoted add/mask mismatch!");
    assert_eq!(u64::from_le_bytes(d[32..40].try_into().unwrap()), 0, "Nat.sub(0, 1) must saturate to 0!");
    assert_eq!(u64::from_le_bytes(d[40..48].try_into().unwrap()), 1000, "UInt64 1000/0 ^ 1000%0 must equal 1000!");
    assert_eq!(u64::from_le_bytes(d[48..56].try_into().unwrap()), 1000, "UInt32 1000/0 ^ 1000%0 must equal 1000!");
    assert_eq!(u64::from_le_bytes(d[56..64].try_into().unwrap()), 6, "UInt32 3 <<< 33 must mask shift to 1 -> 6!");
    assert!(d[64..72].iter().all(|&b| b == 0x00), "inline memset 40B x 0x00 tail mismatch!");
    assert!(d[72..104].iter().all(|&b| b == 0xFF), "inline memset 32B x 0xFF mismatch!");
    assert!(d[104..124].iter().all(|&b| b == 0xAB), "inline memset 20B x 0xAB mismatch!");
    assert!(d[124..128].iter().all(|&b| b == 0x55), "inline memset overwrote sentinel bytes!");
    // 5. Positive LiteSVM checks matching Runtime.lean syscall models (sol_memcmp_ + 40B Clock):
    assert_eq!(u64::from_le_bytes(d[128..136].try_into().unwrap()), 0, "sol_memcmp_ equal 32B must return 0");
    assert_eq!(u64::from_le_bytes(d[136..144].try_into().unwrap()), 0xFFFF_FFFD, "sol_memcmp_ byte 31 (5 - 8) must return -3i32 as u32");
    assert_eq!(u64::from_le_bytes(d[144..152].try_into().unwrap()), 111_222, "Clock.slot mismatch");
    assert_eq!(u64::from_le_bytes(d[152..160].try_into().unwrap()), 1_700_000_000, "Clock.epoch_start_timestamp mismatch");
    assert_eq!(u64::from_le_bytes(d[160..168].try_into().unwrap()), 42, "Clock.epoch mismatch");
    assert_eq!(u64::from_le_bytes(d[168..176].try_into().unwrap()), 43, "Clock.leader_schedule_epoch mismatch");
    assert_eq!(u64::from_le_bytes(d[176..184].try_into().unwrap()), 1_700_000_999, "Clock.unix_timestamp mismatch");
    // 6. Multi-slice sol_sha256(["ab", "c"]) must match LeanSVM.Sha256.nist_abc across all 32 bytes!
    let nist_abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    assert_eq!(&d[184..216], &nist_abc[..], "multi-slice sol_sha256([\"ab\", \"c\"]) 32B digest mismatch!");
    // 7. Non-scalar register boundaries (`natSeed = 0` -> `none`, `.error 42`, `⟨3, 4, false⟩`, `sumOptLoop 0 none`)
    assert_eq!(u64::from_le_bytes(d[216..224].try_into().unwrap()), 77, "useOpt(none) must return 77");
    assert_eq!(u64::from_le_bytes(d[224..232].try_into().unwrap()), 1042, "useExc(.error 42) must return 1042");
    assert_eq!(u64::from_le_bytes(d[232..240].try_into().unwrap()), 7, "useTriplet(⟨3,4,false⟩) must return 7");
    assert_eq!(u64::from_le_bytes(d[240..248].try_into().unwrap()), 999, "sumOptLoop 0 none must return none -> 999");
    assert_eq!(u64::from_le_bytes(d[248..256].try_into().unwrap()), 33, "useRedArg 0 0 must return 33");
    assert!(meta.compute_units_consumed < 650, "expected inline memsets + scalar guards + syscalls + non-scalar helpers < 650 CUs, got {}", meta.compute_units_consumed);

    // Also test positive non-zero Nat.sub (5 - 1 = 4) and positive non-zero div/mod (1000 / 7 = 142, 1000 % 7 = 6, 142 ^ 6 = 136)
    let mut ix_pos = Vec::with_capacity(42);
    ix_pos.extend_from_slice(&10u32.to_le_bytes());
    ix_pos.extend_from_slice(&20u32.to_le_bytes());
    ix_pos.extend_from_slice(&50u32.to_le_bytes());
    ix_pos.extend_from_slice(&8u32.to_le_bytes());
    ix_pos.extend_from_slice(&6u32.to_le_bytes());
    ix_pos.extend_from_slice(&7u32.to_le_bytes());
    ix_pos.push(10u8);
    ix_pos.push(20u8);
    ix_pos.extend_from_slice(&5u64.to_le_bytes());
    ix_pos.extend_from_slice(&7u64.to_le_bytes());
    send_ix(&mut svm, &payer, &[], Instruction {
        program_id,
        accounts: vec![AccountMeta::new(out_addr, false)],
        data: ix_pos,
    }).expect("compiler_regression positive scalar case failed");
    let dp = &svm.get_account(&out_addr).unwrap().data;
    assert_eq!(u64::from_le_bytes(dp[0..8].try_into().unwrap()), 30);
    assert_eq!(u64::from_le_bytes(dp[8..16].try_into().unwrap()), 42);
    assert_eq!(u64::from_le_bytes(dp[16..24].try_into().unwrap()), 42);
    assert_eq!(u64::from_le_bytes(dp[32..40].try_into().unwrap()), 4, "Nat.sub(5, 1) = 4");
    assert_eq!(u64::from_le_bytes(dp[40..48].try_into().unwrap()), 142 ^ 6, "UInt64 1000/7 ^ 1000%7");
    assert_eq!(u64::from_le_bytes(dp[48..56].try_into().unwrap()), 142 ^ 6, "UInt32 1000/7 ^ 1000%7");
    // 7. Non-scalar register boundaries (`natSeed = 5, div64In = 7` -> `some 7`, `.ok (5, 7)`, `⟨5, 7, true⟩`, `sumOptLoop 5 none`)
    assert_eq!(u64::from_le_bytes(dp[216..224].try_into().unwrap()), 107, "useOpt(some 7) must return 107 (not 100!)");
    assert_eq!(u64::from_le_bytes(dp[224..232].try_into().unwrap()), 57, "useExc(.ok (5, 7)) must return 57");
    assert_eq!(u64::from_le_bytes(dp[232..240].try_into().unwrap()), 13, "useTriplet(⟨5,7,true⟩) must return 13");
    assert_eq!(u64::from_le_bytes(dp[240..248].try_into().unwrap()), 15, "sumOptLoop 5 none must return some 15");
    assert_eq!(u64::from_le_bytes(dp[248..256].try_into().unwrap()), 40, "useRedArg 5 7 must return 40");

    // And test UInt32 divisor = 0x1_0000_0000 (low 32 bits == 0, high 32 bits != 0 -> UInt32 div/mod by 0!)
    let mut ix_data2 = Vec::with_capacity(42);
    ix_data2.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    ix_data2.extend_from_slice(&1u32.to_le_bytes());
    ix_data2.extend_from_slice(&0u32.to_le_bytes());
    ix_data2.extend_from_slice(&1u32.to_le_bytes());
    ix_data2.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    ix_data2.extend_from_slice(&0x0000_8000u32.to_le_bytes());
    ix_data2.push(200u8);
    ix_data2.push(150u8);
    ix_data2.extend_from_slice(&5u64.to_le_bytes());
    ix_data2.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // UInt64 div by 2^32 (=0, rem=1000), UInt32 div by 0!
    send_ix(&mut svm, &payer, &[], Instruction {
        program_id,
        accounts: vec![AccountMeta::new(out_addr, false)],
        data: ix_data2,
    }).expect("compiler_regression high-bit div32=0 failed");
    let d2 = &svm.get_account(&out_addr).unwrap().data;
    assert_eq!(u64::from_le_bytes(d2[32..40].try_into().unwrap()), 4, "Nat.sub(5, 1) must equal 4!");
    assert_eq!(u64::from_le_bytes(d2[40..48].try_into().unwrap()), 1000, "UInt64 1000 / 2^32 ^ 1000 % 2^32 = 1000");
    assert_eq!(u64::from_le_bytes(d2[48..56].try_into().unwrap()), 1000, "UInt32 div/mod with low32==0 must NOT trap!");

    println!(
        "[PASS] CompilerOpt  | .so = {:>6} B | CUs = {:>5} (ALU32 bit-31 + VRange + 3x memset + Nat.sub + total div/mod0 + shift32 + validator!)",
        so.len(), meta.compute_units_consumed
    );
}

fn bench_vs_rust() {
    println!("\n==================================================================================");
    println!("  HEAD-TO-HEAD BENCHMARK: LeanSVM (Lean 4) vs Hand-Rolled `#![no_std]` Rust (LLVM 22 -O3)");
    println!("==================================================================================");

    // 1. Noop
    let lean_noop = load_so("noop.so");
    let rust_noop = load_so("rust/rust_noop.so");
    let run_noop = |so: &[u8]| -> u64 {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let pid = Address::new_unique();
        svm.add_program(pid, so).unwrap();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        send_ix(&mut svm, &payer, &[], Instruction { program_id: pid, accounts: vec![], data: vec![] })
            .unwrap()
            .compute_units_consumed
    };
    let (ln_cu, rn_cu) = (run_noop(&lean_noop), run_noop(&rust_noop));
    println!(
        "  Noop         | Lean: {:>5} B, {:>4} CU | Rust: {:>5} B, {:>4} CU | Size: {:.2}x",
        lean_noop.len(), ln_cu, rust_noop.len(), rn_cu,
        rust_noop.len() as f64 / lean_noop.len() as f64
    );

    // 2. Counter (init, inc, add)
    let lean_cnt = load_so("counter.so");
    let rust_cnt = load_so("rust/rust_counter.so");
    let run_cnt = |so: &[u8]| -> (u64, u64, u64) {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let acc = Address::new_unique();
        let pid = Address::new_unique();
        svm.add_program(pid, so).unwrap();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        svm.set_account(acc, Account { lamports: 1_000_000, data: vec![0u8; 8], owner: pid, ..Default::default() }).unwrap();
        let c0 = send_ix(&mut svm, &payer, &[], Instruction { program_id: pid, accounts: vec![AccountMeta::new(acc, false)], data: vec![0u8] }).unwrap().compute_units_consumed;
        let c1 = send_ix(&mut svm, &payer, &[], Instruction { program_id: pid, accounts: vec![AccountMeta::new(acc, false)], data: vec![1u8] }).unwrap().compute_units_consumed;
        let mut ad = vec![2u8]; ad.extend_from_slice(&41u64.to_le_bytes());
        let c2 = send_ix(&mut svm, &payer, &[], Instruction { program_id: pid, accounts: vec![AccountMeta::new(acc, false)], data: ad }).unwrap().compute_units_consumed;
        assert_eq!(u64::from_le_bytes(svm.get_account(&acc).unwrap().data[0..8].try_into().unwrap()), 42);
        (c0, c1, c2)
    };
    let (lc0, lc1, lc2) = run_cnt(&lean_cnt);
    let (rc0, rc1, rc2) = run_cnt(&rust_cnt);
    println!(
        "  Counter      | Lean: {:>5} B, {}/{}/{} CU | Rust: {:>5} B, {}/{}/{} CU | Size: {:.2}x",
        lean_cnt.len(), lc0, lc1, lc2, rust_cnt.len(), rc0, rc1, rc2,
        rust_cnt.len() as f64 / lean_cnt.len() as f64
    );

    // 3. Vault (3 accounts + 32B pubkey eq + lamport transfer + sol_log_)
    let lean_vlt = load_so("vault.so");
    let rust_vlt = load_so("rust/rust_vault.so");
    let run_vlt = |so: &[u8]| -> u64 {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let auth = Keypair::new();
        let vlt = Address::new_unique();
        let dst = Address::new_unique();
        let pid = Address::new_unique();
        svm.add_program(pid, so).unwrap();
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        svm.set_account(vlt, Account { lamports: 10_000_000, data: auth.pubkey().to_bytes().to_vec(), owner: pid, ..Default::default() }).unwrap();
        svm.set_account(dst, Account { lamports: 2_000_000, data: vec![], owner: SYSTEM_PROGRAM_ID, ..Default::default() }).unwrap();
        let cu = send_ix(&mut svm, &payer, &[&auth], Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new_readonly(auth.pubkey(), true),
                AccountMeta::new(vlt, false),
                AccountMeta::new(dst, false),
            ],
            data: 3_500_000u64.to_le_bytes().to_vec(),
        }).unwrap().compute_units_consumed;
        assert_eq!(svm.get_account(&dst).unwrap().lamports, 5_500_000);
        cu
    };
    let (lv_cu, rv_cu) = (run_vlt(&lean_vlt), run_vlt(&rust_vlt));
    println!(
        "  Vault        | Lean: {:>5} B, {:>4} CU | Rust: {:>5} B, {:>4} CU | Size: {:.2}x",
        lean_vlt.len(), lv_cu, rust_vlt.len(), rv_cu,
        rust_vlt.len() as f64 / lean_vlt.len() as f64
    );

    // 4. DutchAuction (Token-2022 NFT + Clock + System CPI + PDA CPI)
    let lean_auc = load_so("dutch_auction.so");
    let rust_auc = load_so("rust/rust_dutch_auction.so");
    let run_auc = |so: &[u8]| -> (u64, u64) {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        let seller = Keypair::new();
        let buyer = Keypair::new();
        let pid = Address::new_unique();
        svm.add_program(pid, so).unwrap();
        svm.airdrop(&payer.pubkey(), 5_000_000_000).unwrap();
        svm.airdrop(&seller.pubkey(), 1_000_000_000).unwrap();
        svm.airdrop(&buyer.pubkey(), 5_000_000_000).unwrap();
        let auction = Address::new_unique();
        let (pda, bump) = Address::find_program_address(&[b"auct", auction.as_ref()], &pid);
        svm.set_account(auction, Account { lamports: 10_000_000, data: vec![0u8; 144], owner: pid, ..Default::default() }).unwrap();
        let mint = create_mint(&mut svm, &payer, SPL_TOKEN_2022_ID, payer.pubkey(), 0);
        let s_nft = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint, seller.pubkey());
        let e_nft = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint, pda);
        let b_nft = create_token_account(&mut svm, &payer, SPL_TOKEN_2022_ID, mint, buyer.pubkey());
        mint_tokens(&mut svm, &payer, SPL_TOKEN_2022_ID, mint, s_nft, &payer, 1);
        let mut cd = vec![0u8, bump, 0];
        cd.extend_from_slice(&1_000_000_000u64.to_le_bytes());
        cd.extend_from_slice(&200_000_000u64.to_le_bytes());
        cd.extend_from_slice(&100u64.to_le_bytes());
        cd.extend_from_slice(&500u64.to_le_bytes());
        let c_create = send_ix(&mut svm, &payer, &[&seller], Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new_readonly(seller.pubkey(), true),
                AccountMeta::new(auction, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new(s_nft, false),
                AccountMeta::new(e_nft, false),
                AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
            ],
            data: cd,
        }).unwrap().compute_units_consumed;
        let mut clk = svm.get_sysvar::<Clock>(); clk.slot = 300; svm.set_sysvar::<Clock>(&clk);
        let mut bd = vec![1u8]; bd.extend_from_slice(&650_000_000u64.to_le_bytes());
        let c_buy = send_ix(&mut svm, &payer, &[&buyer], Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(buyer.pubkey(), true),
                AccountMeta::new(seller.pubkey(), false),
                AccountMeta::new(auction, false),
                AccountMeta::new_readonly(pda, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new(e_nft, false),
                AccountMeta::new(b_nft, false),
                AccountMeta::new_readonly(SPL_TOKEN_2022_ID, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data: bd,
        }).unwrap().compute_units_consumed;
        assert_eq!(token_balance(&svm, &b_nft), 1);
        (c_create, c_buy)
    };
    let (la0, la1) = run_auc(&lean_auc);
    let (ra0, ra1) = run_auc(&rust_auc);
    println!(
        "  DutchAuction | Lean: {:>5} B, {}/{} CU | Rust: {:>5} B, {}/{} CU | Size: {:.2}x",
        lean_auc.len(), la0, la1, rust_auc.len(), ra0, ra1,
        rust_auc.len() as f64 / lean_auc.len() as f64
    );
    println!("==================================================================================");
}

fn main() {
    println!("==================================================================================");
    println!("  lean-svm Full LiteSVM Verification & CU Benchmarks (SPL Token + Token-2022)");
    println!("==================================================================================");
    test_noop();
    test_counter();
    test_vault();
    test_hashcheck();
    test_private_spend();
    test_shielded_pool();
    test_amm();
    test_lending();
    test_dutch_auction();
    test_bonding_curve();
    test_security_regressions();
    test_compiler_optimizations();
    bench_vs_rust();
    println!("  ALL 10 FORMALLY VERIFIED LEAN 4 PROGRAMS + HEAD-TO-HEAD RUST BENCHMARKS PASSED!");
    println!("==================================================================================");
}
