# Ghidra Processor Module for Hitachi HCD62121

**Status**: Disassembly mostly matches MAME reference, but pcode needs to be fixed and adjusted to be more decompiler-friendly.

Used in various Casio handhelds:
* Calculators (CFX-9850);
* Organizers: Picky Talk / Super Denshi Techou Jr. (JD-xxx), Magic Diary (JD-5000);
* Likely any devices in HD621xx family (e.g. HD62119A03, unconfirmed until one is dumped);

The "C" in HCD is used for [chip-on-board CPUs](https://www.hitachi.co.jp/New/cnews/9812/1217a.html).

## References

* http://martin.poupe.org/casio/
* https://github.com/mamedev/mame/blob/master/src/devices/cpu/hcd62121/hcd62121.cpp

## This copy: a maintained fork

This directory is a fork of [qufb/HCD62121](https://github.com/qufb/HCD62121)
(MIT, see `LICENSE`), published as
[codyps/HCD62121](https://github.com/codyps/HCD62121) and vendored here so that
the CFX-9850 analysis is reproducible.  It is not a pristine upstream checkout:
every change below is deliberate and was checked against MAME's
`src/devices/cpu/hcd62121/hcd62121.cpp`.

Upstream's own status note ("pcode needs to be fixed and adjusted to be more
decompiler-friendly") is the reason for the fork.  The instruction *table* is
kept as-is where it agrees with MAME; the p-code was repaired.

| Change | Why |
| --- | --- |
| `ld LAR,nn` (`DF`) takes a one-byte immediate | MAME and the ROM's init (`df 00 dd 08 fc`) use one byte; the 16-bit form lost alignment from the first `DF`. |
| `jmp rX` (`98`) reads the register *pair* (`(X & 0x40) ? (X-1)\|0x40 : (X+1)\|0x40` for the low half) | Upstream used an 8-bit address; every computed jump got the wrong target. |
| `ldm` (`C4`-`C7`) is a store **or** a load, and the immediate store zero-extends | MAME `case 0xC4..0xC7`: byte 1 bit 7 = immediate source; otherwise byte 2 bit 7 = store.  Upstream stored in both directions.  The 48 constructors are generated systematically (4 sizes x 8 index modes x 2 directions/immediate). |
| `push`/`pop` use a big-endian pair at `SP-1:SP`, `SP -= 2` / `SP += 2`, and push truncates the 4-byte ram pointer to its low 16 bits | MAME `op_pushw`/`op_popw`: low byte at `SP`, high at `SP-1`; a 16-bit little-endian word at `SP-2` put the bytes in the wrong order, and an untruncated 4-byte store clobbered `SP+1:SP+2`. |
| `reti` (`9E`) pops `IP` then `CS` | MAME `op_popw` then `op_popb`; a timer return has to restore the code segment. |
| Register pairs (`D6`, `DE`, `E8`, `EA`, `EB`) are little-endian: low byte at `rX`, high at `rX+1` | MAME `m_sp = m_reg[r] \| (m_reg[r+1] << 8)` etc.; Martin Poupe's `C1 75 34 12` / `98 76` example is the same convention.  The old spec formed `(rX << 8) \| r[X+1]`, i.e. swapped every 16-bit bank/pointer load and store. |
| `C2`/`C3` are 3-byte variable-size immediate loads, not 6/10-byte ones | MAME's disassembler: `movq/movt reg,i8`; its `datasize()` takes the size from `DSIZE`.  The old constructors consumed four/eight immediate bytes and would lose alignment if these opcodes appeared. |
| `segment()` takes a one-byte base | `DS`/`SS` are one byte; the 2-byte signature made Ghidra log "Input parameter size does not match" and stopped the decompiler folding `DS:off`. |
| `extrapop="0"` in the cspec | The CPU's return address is on the emulated `SS:SP` stack, not an ABI stack; `unknown` confused stack analysis. |
| The cspec tags `R00`-`R7F`, `F`, `DS`, `SS`, `CS`, `DSIZE`, `TIME`, `LAR` as `<global>` | The 128-byte register file is the CPU's machine state.  Without this the decompiler invented an `in_Rxx` input for every register read before write, and the C output was unusable. |
| `SP` is the stack pointer with `growth="negative"` | Matches `op_pushw`: the stack grows down from `0x02FF`; the explicit `push16`/`pop16` p-code supplies the accesses. |

Build/install it with the CFX-9850 analysis's `Install-HCD62121.cmd`
([calc-link](https://github.com/codyps/calc-link/tree/master/ti-link/references/casio-9850));
that copies this directory into the bundled Ghidra
(`Ghidra/Processors/HCD62121`), builds the Java analyzer with
`Build-HCD62121.ps1` (or Gradle), and runs `SleighCompile`.  The analysis that
uses it is described in the same directory's `README.md`.

### Cross-segment analyzer

`src/main/java/hcd62121/Hcd62121SegmentFixupAnalyzer.java` is an instruction
analyzer that runs just before function creation.  It finds every `ld CS,nn`,
links the following `call`/`jmp`/`ret`/`reti` to `(segment << 16) |
(offset + 2)` in the new segment, disassembles there, and creates functions for
call targets.  This is the same correction as `Cfx9850Rom.java`'s `fixup`
mode, now part of normal analysis.  The script mode remains for headless runs
and for re-running the pass on an existing project.  Disable it in
Analysis -> Options if a project needs the old flow.

The analysis tools that go with this module — the `hcd62121_dis.py`
disassembler/flow walker, the seed/name files and the `Cfx9850Rom.java`
headless seed/fixup/export script — are in that calc-link directory.  This
published fork also carries copies under `tools/` and `ghidra_scripts/`; see
[`tools/README.md`](https://github.com/codyps/HCD62121/blob/main/tools/README.md).

Known limits (kept from upstream, documented rather than hidden): the `q`/`t`
and `ldm` `C6`/`C7` byte counts are read from `DSIZE` at run time, but the
mnemonic still prints the encoding class (`#4`/`#8`) because Sleigh cannot
print a run-time size; the multi-byte `q`/`t` arithmetic and shifts still
operate byte-by-byte without carry/borrow or cross-byte shifting (MAME's
`op_add`/`op_sub`/shift loops do propagate); the BCD `adb`/`sbb` are modelled
as binary add/sub; the register file wraps at 0x7f in MAME but not everywhere
in Sleigh's `register` space; and the `ld (LAR),rX` register form is limited
to the canonical `0x00/0x20/0x40/0x60` index bytes the ROM uses.  Two memory
addressing details are decoded but not modelled: the `(rXX-)` reverse forms
(`w_mem`'s attach table folds the direction bit into the same R40-R7F index, so
the p-code walks forward), and MAME's `m_lar = ad` side effect (the `(rXX)`
forms leave the last address in `LAR`; the spec only updates `LAR` for the
explicit `ldm`/`8C`/`8D` forms).  About 2.5% of the memory operands in this ROM
are reverse.  The generic E0-EF `in` constructor also covers `E7`/`E9`, which
MAME leaves unimplemented (`E9` is labelled `movw? reg,lar`); they are decoded
as unnamed port reads, which keeps the 2-byte length and the register def.

Some smaller p-code corrections came out of the same comparison:

- Zero-half flags are assigned from comparisons (`(x & 0xf0) != 0`), not from a
  byte value truncated to one bit.  The old form made `ZH`/`ZL` always zero,
  so every conditional branch decompiled with a constant condition.
- The carry flag for `add`/`cmpadd` is the carry *out* (`result < old`), not
  the borrow test (`old < operand`); `sub`/`cmp` keep the borrow.  `CL` is set
  from the low-nibble carry/borrow.
- `q`/`t` (`DSIZE` high/low nibble) and `ldm` `C6`/`C7` loops read `DSIZE` at
  run time instead of assuming 4/8 or 3/4 bytes.
- The stack-to-memory block move (`8C`/`8D`) counts `DSIZE+1` in a 16-bit
  counter, so `DSIZE=0xFF` performs the 256-byte move MAME measures instead of
  wrapping to zero and doing nothing.
- The swap repeat wrappers (`w_op_15=1 & w_op_10_13=3 & w_rep=...`) also
  matched opcodes `8C`-`8F`, so Ghidra read `8D xx` as a two-byte block move
  and skipped the byte after it (every `8C`/`8D` site was de-aligned).  They
  are now constrained to the real swap range `CC`-`CF` (bits 15-12 = 1100).

### Decompiler

The cspec tags the machine state as global: `R00`-`R7F`, `F`, `DS`, `SS`,
`CS`, `DSIZE`, `TIME` and `LAR`.  Before this, every routine that read a
register to which it had not written first was typed with an `in_Rxx`
parameter (`in_R7C`, `in_DS`, ...); now the decompiler prints the actual
register names and the register file behaves like the global state it is.

`SP` stays the declared stack pointer (negative growth, return address at
`SP+1`).  The CPU's explicit `push16`/`pop16` remain in the p-code, so the
decompiler still shows a few `uStack_*` locals for saved return addresses and
a `BADSPACEBASE` where an `SS:SP` store is folded; that is the architecture,
not a missing analysis.  Two cases still fail: the service-test menu at
`00:017F`, whose far jumps reach the unimplemented diagnostic segments
`80`/`A0`/`C0`/`E0` (no device and no p-code), and two tiny routines at
`23:2DC2`/`23:2DD2` where Ghidra 12.2's native decompiler process exits.  The
`decomp` mode records both and continues with the rest of the range.
