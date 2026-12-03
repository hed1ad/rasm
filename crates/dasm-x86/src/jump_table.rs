//! Recognize guarded x86-64 switch dispatches without guessing the table length.

use dasm_core::{Address, MemoryMap};
use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::{MAX_LEN, decode_raw};

const MAX_CASES: u64 = 256;

pub(crate) fn targets(memory: &MemoryMap, window: &[Address]) -> Option<Vec<Address>> {
    if !matches!(window.len(), 3 | 4 | 6 | 7) {
        return None;
    }
    let instructions = window
        .iter()
        .map(|&address| decode_raw(&memory.read_up_to(address, MAX_LEN)?, address).ok())
        .collect::<Option<Vec<_>>>()?;
    let (guard, extension, index, base, width) = match instructions.as_slice() {
        [compare, branch, extension @ .., jump]
            if jump.mnemonic() == Mnemonic::Jmp
                && jump.op0_kind() == OpKind::Memory
                && jump.segment_prefix() == Register::None
                && jump.memory_base() == Register::None
                && jump.memory_index_scale() == 8
                && index_extension(extension, jump.memory_index()) =>
        {
            (
                [compare, branch],
                extension,
                jump.memory_index(),
                Address(jump.memory_displacement64()),
                8,
            )
        }
        [compare, branch, lea, extension @ .., load, add, jump]
            if lea.mnemonic() == Mnemonic::Lea
                && lea.memory_base() == Register::RIP
                && load.mnemonic() == Mnemonic::Movsxd
                && load.op1_kind() == OpKind::Memory
                && load.segment_prefix() == Register::None
                && load.memory_base() == lea.op0_register()
                && load.memory_index().full_register() != lea.op0_register().full_register()
                && load.memory_index_scale() == 4
                && index_extension(extension, load.memory_index())
                && load.memory_displacement64() == 0
                && load.op0_register() != lea.op0_register()
                && add.mnemonic() == Mnemonic::Add
                && add.op0_kind() == OpKind::Register
                && add.op1_kind() == OpKind::Register
                && add.op0_register() == load.op0_register()
                && add.op1_register() == lea.op0_register()
                && jump.mnemonic() == Mnemonic::Jmp
                && jump.op0_kind() == OpKind::Register
                && jump.op0_register() == load.op0_register() =>
        {
            (
                [compare, branch],
                extension,
                load.memory_index(),
                Address(lea.ip_rel_memory_address()),
                4,
            )
        }
        _ => return None,
    };
    let [compare, branch] = guard;
    let dispatch = instructions
        .iter()
        .filter(|insn| insn.ip() >= branch.next_ip());
    if !instructions
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a.next_ip() == b.ip()))
        || compare.mnemonic() != Mnemonic::Cmp
        || branch.mnemonic() != Mnemonic::Ja
        || compare.op0_kind() != OpKind::Register
        || index == Register::None
        || compare.op0_register().full_register() != index.full_register()
        || (extension.is_empty() && compare.op0_register() != index)
        || (!extension.is_empty() && compare.op0_register() != index.full_register32())
        || dispatch
            .into_iter()
            .any(|insn| insn.ip() == branch.near_branch_target())
    {
        return None;
    }
    let count = compare.try_immediate(1).ok()?.checked_add(1)?;
    if !(2..=MAX_CASES).contains(&count) {
        return None;
    }
    if !memory.region_at(base).is_some_and(|region| {
        let perms = region.perms();
        perms.read && !perms.write && !perms.execute
    }) {
        return None;
    }
    let raw = memory.read(base, usize::try_from(count * width).ok()?)?;
    let mut targets = Vec::new();
    for entry in raw.chunks_exact(usize::try_from(width).ok()?) {
        let target = if width == 8 {
            Address(u64::from_le_bytes(entry.try_into().ok()?))
        } else {
            let offset = i32::from_le_bytes(entry.try_into().ok()?);
            Address(base.get().checked_add_signed(i64::from(offset))?)
        };
        if !memory
            .region_at(target)
            .is_some_and(|region| region.perms().execute)
            || decode_raw(&memory.read_up_to(target, MAX_LEN)?, target).is_err()
        {
            return None;
        }
        targets.push(target);
    }
    targets.sort_unstable();
    targets.dedup();
    Some(targets)
}

fn index_extension(instructions: &[Instruction], index: Register) -> bool {
    match instructions {
        [] => true,
        [mov] => {
            mov.mnemonic() == Mnemonic::Mov
                && mov.op0_kind() == OpKind::Register
                && mov.op1_kind() == OpKind::Register
                && index.is_gpr64()
                && mov.op0_register() == index.full_register32()
                && mov.op1_register() == mov.op0_register()
        }
        _ => false,
    }
}
