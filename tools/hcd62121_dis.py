"""Disassembler for the Hitachi HCD62121, the CPU of the Casio CFX-9850GB Plus.

Follows the ROM's control flow from its reset code, through the cross-segment
"access points" (ld CS,nn then call or jump) and the vector tables (little-
endian 16-bit offsets, 2 bytes apart, reached with ld#2 ... jmp rX). What no
jump reaches is proposed by a linear sweep and kept only once it connects to
code the flow reached: by a call or a jump, by an address that code loads, or
by a vector table it names. The data segment in effect (ld DS,nn) resolves the
16-bit addresses the code loads (C1 rX,lo,hi) to bytes of the ROM.

The instruction set is Martin Poupe's (martin.poupe.org/casio), MAME's
hcd62121 core and qufb's Sleigh spec (github.com/qufb/HCD62121), which the
Ghidra project uses.

  python tools/hcd62121_dis.py dis                 disassemble, cache, write rom.lst and the Ghidra seed files
  python tools/hcd62121_dis.py dis --cached        only reload the cache (the query commands do this anyway)
  python tools/hcd62121_dis.py at 22:25EC [N]      N instructions from an address
  python tools/hcd62121_dis.py func 22:25EC        the function containing an address
  python tools/hcd62121_dis.py xref 22:25EC        the calls, jumps and address loads that name an address
  python tools/hcd62121_dis.py refs 22:25EC        the same, and where the ROM holds the offset as a 16-bit word
  python tools/hcd62121_dis.py callers 22:25EC [N] the call graph up from an address
  python tools/hcd62121_dis.py str Receive         strings containing text
  python tools/hcd62121_dis.py io                  instructions that read IN0 or PORT, or write PORT
  python tools/hcd62121_dis.py tables              the vector tables found
  python tools/hcd62121_dis.py bytes 22:25E0 64    hex dump
  python tools/hcd62121_dis.py labels              the labels file, as used

Addresses are SEGMENT:OFFSET in hex, or a bare offset (the ROM's segment 20).
The ROM is segments 20 to 27 and the CPU's internal ROM is segment 0; 28 to
2F hold the Software Library's data.  HCD_MAIN, HCD_OUT, HCD_CPU and
HCD_LABELS override the image, output directory and labels (for the 512 KB
CFX-9850G images; see Analyze-CFX9850.cmd).  Without them the tool looks in
ti-link/references/downloads/rom (the analysis workspace) and then in tools/rom
(a standalone checkout), and writes to the workspace's ghidra/ directory or to
tools/out.  Function names come from the labels file (tools/hcd62121.labels):
one "SEG:OFF name" a line, plus "seed", "assume" and "data" directives and "#"
comments.
"""

import bisect
import os
import pickle
import re
import sys
import time
from collections import defaultdict, deque

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
# The analysis workspace keeps the images under ti-link/references/downloads/rom;
# a standalone checkout uses tools/rom.  HCD_MAIN/HCD_CPU point at the images
# directly, so neither layout is required.
ROMDIR = os.path.join(ROOT, "ti-link", "references", "downloads", "rom")
if not os.path.isdir(ROMDIR):
    ROMDIR = os.path.join(HERE, "rom")
# The default is the CFX-9850GB Plus image.  HCD_MAIN/HCD_OUT/HCD_CPU/HCD_LABELS
# let the same tool analyse another firmware image (e.g. the 512 KB CFX-9850G):
#   set HCD_MAIN=...\cfx9850.bin
#   set HCD_OUT=...\ghidra\cfx9850g
#   set HCD_LABELS=...\tools\hcd62121-9850g.labels
MAIN = os.environ.get("HCD_MAIN") or os.path.join(ROMDIR, "CFX-9850GBPlus", "r27v802d-34.lsi2")
CPU = os.environ.get("HCD_CPU") or os.path.join(ROMDIR, "CFX-9850G", "hcd62121.bin")
_default_out = os.path.join(ROOT, "ti-link", "references", "ghidra", "cfx9850gb-plus")
if not os.path.isdir(os.path.dirname(_default_out)):
    _default_out = os.path.join(HERE, "out")
OUTDIR = os.environ.get("HCD_OUT") or _default_out
CACHE = os.path.join(OUTDIR, "hcd.dis.pkl")
LISTING = os.path.join(OUTDIR, "rom.lst")
ENTRIES = os.path.join(OUTDIR, "hcd.entries.txt")      # read by Cfx9850Rom.java seed
ANNOTATIONS = os.path.join(OUTDIR, "hcd.annotations.txt")  # and by its fixup
LABELS = os.environ.get("HCD_LABELS") or os.path.join(HERE, "hcd62121.labels")

ROM_SEG = 0x20
CODE_SEGS = [0] + list(range(ROM_SEG, ROM_SEG + 8))   # the CPU's ROM and the calculator's
SUF = (".b", ".w", ".q", ".t")
ALU = {
    0x00: "sh", 0x04: "msk", 0x08: "sh", 0x0C: "tst",
    0x10: "xor", 0x14: "cmp", 0x18: "mov", 0x1C: "cmpadd",
    0x20: "sh", 0x24: "or", 0x28: "sh", 0x2C: "and",
    0x30: "sbb", 0x34: "sub", 0x38: "adb", 0x3C: "add",
}
COND = ("zh", "zl", "c", "z", "nzh", "nzl", "nc", "nz")
_UNKNOWN = object()
LOW = bytes(range(0x80))
# The segments a far jump can name: the CPU's ROM, the video RAM, the calculator's ROM, RAM.
SEGMENTS = frozenset([0x00, 0x08] + list(range(ROM_SEG, ROM_SEG + 8)) + [0x40, 0x41])
TERMINATORS = ("ret", "reti", "jmp")
# Opcodes real routines use rarely: timers of other devices, swaps, stack to memory moves.
EXOTIC = frozenset([0x80, 0x84, 0x8C, 0x8D, 0xB0, 0xB2, 0xB8, 0xBC, 0xC2, 0xC3, 0xCC, 0xCD,
                    0xCE, 0xCF, 0xE7, 0xE9, 0xEC, 0xF4, 0xF6, 0xF8, 0xF9, 0xFA, 0xFB])

# Opcodes 80 and up: (name, operand kind).  Lengths follow the Sleigh spec.
OPS = {
    0x88: ("jmp", "a16"), 0x89: ("jmpf", "a24"), 0x8A: ("call", "a16"),
    0x8C: ("popm", "-"), 0x8D: ("pushm", "-"), 0x8E: ("unk8e", "-"),
    0x98: ("jmp", "reg"),
    0x9E: ("reti", "-"), 0x9F: ("ret", "-"),
    0xB0: ("unkb0", "i8"), 0xB1: ("port_ctrl", "i8"), 0xB2: ("timer_set", "reg"), 0xB3: ("timer_set", "i8"),
    0xB4: ("out KOH", "reg"), 0xB5: ("out KOH", "i8"), 0xB6: ("out KOL", "reg"), 0xB7: ("out KOL", "i8"),
    0xB8: ("unkb8", "reg"), 0xB9: ("unkb9", "i8"), 0xBB: ("jmpcl", "a16"), 0xBC: ("unkbc", "i8"), 0xBF: ("jmpncl", "a16"),
    # C2/C3 are 3-byte variable-size loads (one immediate byte, zero-extended),
    # not 4/8 immediate bytes; see MAME's disassembler (movq/movt reg,i8).
    0xC0: ("ld#1", "ri"), 0xC1: ("ld#2", "ri16"), 0xC2: ("ld.q", "ri"), 0xC3: ("ld.t", "ri"),
    0xC4: ("ldm.b", "lar"), 0xC5: ("ldm.w", "lar"), 0xC6: ("ldm.q", "lar"), 0xC7: ("ldm.t", "lar"),
    0xCC: ("swap.b", "mem"), 0xCD: ("swap.w", "mem"), 0xCE: ("swap.q", "mem"), 0xCF: ("swap.t", "mem"),
    0xD0: ("ld CS", "reg"), 0xD1: ("ld CS", "i8"), 0xD2: ("ld DSIZE", "reg"), 0xD3: ("ld DSIZE", "i8"),
    0xD4: ("ld SS", "reg"), 0xD5: ("ld SS", "i8"), 0xD6: ("ld SP", "reg"), 0xD7: ("ld SP", "i16"),
    0xD8: ("ld F", "reg"), 0xD9: ("ld F", "i8"), 0xDC: ("ld DS", "reg"), 0xDD: ("ld DS", "i8"),
    0xDE: ("ld LAR", "reg"), 0xDF: ("ld LAR", "i8"),
    0xE0: ("ld IN0", "rreg"), 0xE1: ("ld OPT", "rreg"), 0xE2: ("ld KI", "rreg"), 0xE3: ("ld DSIZE", "rreg"),
    0xE4: ("ld F", "rreg"), 0xE5: ("ld TIME", "rreg"), 0xE6: ("ld PORT", "rreg"), 0xE7: ("ld 0xE7", "rreg"),
    0xE8: ("ld LAR", "rreg"), 0xE9: ("ld LAR?", "rreg"), 0xEA: ("ld IP", "rreg"), 0xEB: ("ld SP", "rreg"),
    0xEC: ("ld 0xEC", "rreg"), 0xED: ("ld DS", "rreg"), 0xEE: ("ld CS", "rreg"), 0xEF: ("ld SS", "rreg"),
    0xF0: ("ld OPT", "wreg"), 0xF1: ("ld OPT", "i8"), 0xF2: ("ld PORT", "wreg"), 0xF3: ("ld PORT", "i8"),
    0xF4: ("unkf4", "reg"), 0xF5: ("unkf5", "i8"), 0xF6: ("unkf6", "reg"), 0xF7: ("timer_ctrl", "i8"),
    0xF8: ("unkf8", "i8"), 0xF9: ("unkf9", "reg"), 0xFA: ("unkfa", "reg"), 0xFB: ("unkfb", "reg"),
    0xFC: ("timer_clear", "-"), 0xFD: ("timer_wait_low", "-"), 0xFE: ("timer_wait", "-"), 0xFF: ("nop", "-"),
}
for _i in range(8):
    OPS[0x90 + _i] = (f"ret{COND[_i]}", "-")
    OPS[0xA0 + _i] = (f"jmp{COND[_i]}", "a16")
    OPS[0xA8 + _i] = (f"call{COND[_i]}", "a16")
OPS[0x80] = ("unk80", "i8")     # used in the JD-363 CPU ROM
OPS[0x83] = ("unk83", "-")      # used in this CPU ROM
OPS[0x84] = ("unk84", "-")


def parse_addr(s):
    """'22:25EC', '2225EC' or '25EC' (the ROM's first segment) -> (segment, offset)."""
    s = s.lower().replace("0x", "")
    if ":" in s:
        seg, off = s.split(":", 1)
        return int(seg, 16), int(off, 16)
    if len(s) <= 4:
        return ROM_SEG, int(s, 16)
    return int(s[:-4], 16), int(s[-4:], 16)


def fmt(seg, off):
    return f"{seg:02X}:{off:04X}"


class Ins:
    __slots__ = ("seg", "off", "length", "data", "text", "kind", "succ", "targets", "refs", "ds", "owner", "how", "weak")

    def __init__(self, seg, off, length, data, text, kind):
        self.seg, self.off, self.length, self.data = seg, off, length, data
        self.text, self.kind = text, kind
        self.succ = []      # (segment, offset) followed without a call
        self.targets = []   # (segment, offset) called or jumped to
        self.refs = []      # (kind, segment, offset) data the instruction names
        self.ds = None      # data segment in effect, if known
        self.owner = None   # (segment, offset) of the entry of the function
        self.how = None     # how the routine was found: 'flow', 'call', 'load', 'table', 'orphans'
        self.weak = False   # a routine of one or two instructions: only a reference can vouch for it

    @property
    def addr(self):
        return self.seg, self.off

    @property
    def next(self):
        return self.seg, self.off + self.length


class Dis:
    def __init__(self):
        self.main = open(MAIN, "rb").read()
        self.cpu = open(CPU, "rb").read()
        self.ins = {}                 # (seg, off) -> Ins
        self.entries = {}             # (seg, off) -> first caller's site, or how the routine was found
        self.calls = defaultdict(list)  # target -> [call sites]
        self.indirect = []            # jmp (rX) sites
        self.labels = {}
        self.strings = []             # (seg, off, text)
        self.tables = []              # (segment, table segment, first, end, [entries])
        self.orphans = set()
        self.load_labels()

    def load_labels(self):
        self.seeds = []                # "seed SEG:OFF": a function to decode from
        self.assume = []               # "assume SEG:OFF END": believe the sweep's candidates in a range
        self.data = set()              # (seg, off) labels that are data, not code
        if not os.path.exists(LABELS):
            return
        with open(LABELS, encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split(None, 2)
                if parts[0] == "seed":
                    self.seeds.append(parse_addr(parts[1]))
                    continue
                if parts[0] == "assume":
                    a = parse_addr(parts[1])
                    b = parse_addr(parts[2])
                    self.assume.append((a, b))
                    continue
                if parts[0] == "data":
                    self.data.add(parse_addr(parts[1]))
                    if len(parts) > 2:
                        self.labels[parse_addr(parts[1])] = (parts[2], "")
                    continue
                seg, off = parse_addr(parts[0])
                self.labels[(seg, off)] = (parts[1], parts[2] if len(parts) > 2 else "")

    @staticmethod
    def reg(r):
        return f"r{r & 0x7F:02X}"

    @staticmethod
    def mreg(r):
        """A memory operand through a register pair; "-" for counting down."""
        return f"(r{0x40 | (r & 0x3F):02X}{'-' if r & 0x40 else '+'})"

    # -- memory -------------------------------------------------------------------
    def rb(self, seg, off):
        off &= 0xFFFF
        if ROM_SEG <= seg < ROM_SEG + 0x10:
            a = ((seg - ROM_SEG) << 16) | off
            return self.main[a] if a < len(self.main) else 0xFF
        if seg == 0:
            return self.cpu[off & 0x7FFF]
        return None

    def block(self, seg, off, n):
        off &= 0xFFFF
        if ROM_SEG <= seg < ROM_SEG + 0x10:
            a = ((seg - ROM_SEG) << 16) | off
            return self.main[a:a + n] if a < len(self.main) else b""
        if seg == 0:
            return self.cpu[off & 0x7FFF:(off & 0x7FFF) + n]
        return b""


    def decode(self, seg, off):
        b = self.rb(seg, off)
        if b is None:
            return None
        data = [b]
        refs = []
        kind = "flow"
        targets = []

        def more(n):
            d = self.block(seg, off + len(data), n)
            if len(d) < n:
                raise ValueError("cut off")
            data.extend(d)
            return d

        try:
            if b < 0x80:
                base, suf, mem = b & 0x3C, SUF[b & 3], bool(b & 0x40)
                if base in (0x00, 0x08, 0x20, 0x28):   # shifts: one operand byte
                    a1, = more(1)
                    name = ALU[base] + {"00": "8", "08": "4"}.get(f"{base:02X}", "1")
                    if base == 0x00 and not a1 & 0x80:
                        text = f"clr{suf} {self.reg(a1)}"      # sh?,8 of 0 fills with zeroes
                    else:
                        text = f"{'shr' if a1 & 0x80 else 'shl'}{suf} {self.mreg(a1) if mem else self.reg(a1)},{name[2:]}"
                else:                                # two operands
                    a1, a2 = more(2)
                    dst = self.mreg(a1) if mem else self.reg(a1)
                    if a1 & 0x80:
                        text = f"{ALU[base]}{suf} {dst},0x{a2:02X}"
                    else:
                        text = f"{ALU[base]}{suf} {self.reg(a2)},{dst}"
            else:
                if b not in OPS:
                    raise ValueError(f"unknown opcode {b:02X}")
                name, arg = OPS[b]
                if arg == "-":
                    text = name
                    if name.startswith("ret"):
                        kind = "ret"
                    elif name == "reti":
                        kind = "reti"
                elif arg in ("a16", "a24"):
                    if arg == "a16":
                        hi, lo = more(2)
                        tgt = (seg, hi << 8 | lo)
                    else:
                        s, hi, lo = more(3)
                        tgt = (s, hi << 8 | lo)
                    text = f"{name} {fmt(*tgt)}"
                    if name.startswith("call"):
                        kind, targets = "call", [tgt]
                    elif name in ("jmp", "jmpf"):
                        kind, targets = "jmp", [tgt]
                    else:                      # conditional jump: both ways
                        kind, targets = "flow", [tgt]
                    if name == "jmpf":
                        refs.append(("seg", tgt[0], 0))
                elif arg == "reg":
                    a1, = more(1)
                    text = f"{name} {self.reg(a1)}"
                    if name == "jmp":
                        kind = "indirect"
                elif arg == "ri":
                    r, v = more(2)
                    text = f"{name} {self.reg(r)},0x{v:02X}"
                elif arg == "i8":
                    v, = more(1)
                    text = f"{name} 0x{v:02X}"
                elif arg == "i16":
                    hi, lo = more(2)
                    text = f"{name} 0x{hi << 8 | lo:04X}"
                elif arg == "ri16":
                    r, lo, hi = more(3)
                    v = hi << 8 | lo
                    text = f"{name} {self.reg(r)},0x{v:04X}"
                    refs.append(("addr", v, r))
                elif arg == "ri32":
                    r, *v = more(5)
                    text = f"{name} {self.reg(r)}," + ",".join(f"0x{x:02X}" for x in v)
                elif arg == "ri64":
                    r, *v = more(9)
                    text = f"{name} {self.reg(r)}," + ",".join(f"0x{x:02X}" for x in v)
                elif arg == "lar":
                    a1, a2 = more(2)
                    pre = "++" if a1 & 0x20 else ("--" if a1 & 0x60 else "")
                    post = "" if a1 & 0x20 else ("--" if a1 & 0x40 else "++")
                    lar = f"({pre}lar{post})"
                    # MAME 0xC4-0xC7: a1 bit 7 makes the source an immediate;
                    # otherwise a2 bit 7 selects store (1) or load (0).
                    if a1 & 0x80:
                        text = f"{name} {lar},0x{a2:02X}"
                    elif a2 & 0x80:
                        text = f"{name} {lar},{self.reg(a2)}"
                    else:
                        text = f"{name} {self.reg(a2)},{lar}"
                elif arg == "mem":
                    a1, a2 = more(2)
                    m = self.mreg(a1)
                    text = f"{name} {m},0x{a2:02X}" if a1 & 0x80 else f"{name} {self.reg(a2)},{m}"
                elif arg in ("rreg", "wreg"):
                    r, = more(1)
                    text = f"{name} {self.reg(r)}"
                    if name in ("ld IN0", "ld PORT"):
                        refs.append(("io", 0, 0))
                    if name == "ld DS":
                        kind = "dsreg"
                else:
                    raise ValueError(arg)
                if b == 0xD1:
                    kind = "cs"
                elif b == 0xDD:
                    refs.append(("ds", data[-1], 0))
                    kind = "ds"
        except ValueError:
            return Ins(seg, off, 1, bytes(data), f"db 0x{b:02X}", "bad")
        return self._end(seg, off, data, text, kind, refs, targets)

    def _end(self, seg, off, data, text, kind, refs, targets=()):
        ins = Ins(seg, off, len(data), bytes(data), text, kind)
        ins.refs = refs
        nxt = ins.next
        if kind == "flow":
            ins.succ = [nxt] + [t for t in targets if t != nxt]
        elif kind in ("ds", "dsreg"):
            ins.succ = [nxt]
        elif kind == "cs":
            # ld CS,nn: the next instruction is fetched from the new segment
            ins.succ = [(data[1], nxt[1])]
        elif kind == "jmp":
            ins.succ = list(targets)
        elif kind == "call":
            ins.succ = [nxt]
        ins.targets = list(targets)
        return ins

    # -- traversal ----------------------------------------------------------------
    def padding(self, seg, off):
        """0xFF between routines: nothing starts in a run of it."""
        b = self.block(seg, off, 2)
        return len(b) < 2 or (b[0] == 0xFF and b[1] == 0xFF)

    def walk(self, roots, how="flow"):
        """Decode from the roots, following every call and jump (breadth first)."""
        work = deque(roots)
        seen = set(roots)
        while work:
            key = work.popleft()
            ins = self.ins.get(key)
            if ins is None:
                if key[0] not in CODE_SEGS or self.padding(*key):
                    continue
                ins = self.decode(*key)
                if ins is None:
                    continue
                self.ins[key] = ins
            for s in ins.succ + ins.targets:
                if s not in seen:
                    seen.add(s)
                    work.append(s)
        for r in roots:
            self.entries.setdefault(r, how)

    def preceded_by_end(self, seg, off):
        """Whether a ret, a jump or 0xFF padding ends right before (seg, off):
        routines follow each other directly, so this is where one may start."""
        b = self.block(seg, off - 4, 4)
        if len(b) < 4:
            return True
        if b[3] in (0xFF, 0x9F):
            return True
        return b[1] in (0x88, 0x89, 0xBB, 0xBF) or 0xA0 <= b[1] <= 0xAF

    def linear(self, seg, off, boundary=False, trial=20, maximum=4000):
        """The routine at (seg, off): its instructions up to the ret or jmp
        that ends it, if it reads like one.

        `boundary`: (seg, off) follows a ret or a jmp of decoded code, so the
        start of a routine is certain and short ones are taken. Otherwise the
        first `trial` instructions must already show a call or a jump, so that
        data costs little.
        """
        run, ctrl, wide, joins = [], 0, 0, False
        while len(run) < maximum:
            if off > 0xFFFF:
                break
            if (seg, off) in self.ins:
                joins = True
                break
            ins = self.decode(seg, off)
            if ins is None or ins.kind == "bad":
                break
            if any((seg, off + k) in self.ins for k in range(1, ins.length)):
                return None                     # would run across a decoded instruction
            run.append(ins)
            wide += ins.data[0] >= 0x80
            if ins.kind in ("call", "ret", "jmp", "indirect") or (ins.kind == "flow" and ins.targets):
                ctrl += 1
            if ins.targets and ins.targets[0][0] not in SEGMENTS:
                return None                     # a jump to no device: data
            if ins.data[0] == 0xD1 and ins.data[1] not in SEGMENTS:
                return None
            if ins.kind in ("ret", "reti", "jmp", "indirect"):
                break
            if len(run) == trial and ctrl < 1:
                return None
            if not boundary and ((len(run) == 8 and wide == 0) or (ins.data[0] == 0xFF and self.rb(seg, off + 3) == 0xFF)):
                return None
            off += ins.length
        n = len(run)
        if n == 0:
            return None
        end = run[-1]
        ended = end.kind in ("ret", "reti", "jmp", "indirect") or joins
        if seg and end.data[0] == 0x9E:
            return None                         # reti: the interrupt handler is in the CPU's ROM
        if boundary:
            if n <= 3:
                return run
            if wide * 5 < n:
                return None
            inner = ctrl - (1 if ended and not joins else 0)
            plain = not any(i.data[0] in EXOTIC for i in run)
            repeats = any(run[k].data == run[k + 1].data == run[k + 2].data for k in range(n - 3))
            return run if inner >= 1 or (plain and not repeats) else None
        if ended:       # not a known boundary: a routine reads like one and follows a ret, a jmp or padding
            if not self.preceded_by_end(seg, run[0].off):
                return None
            if n < 3:    # a thunk of one or two instructions
                run[0].weak = True
                return run
            return run if ctrl >= 1 and wide * 5 >= n else None
        # Runs into a byte nothing decodes: only believe it of long runs.
        return run if n >= 40 and ctrl >= 3 else None

    def sweep(self):
        """The routines no decoded instruction flows into, as candidates.

        Routines follow each other directly after a ret or a jmp, so the byte
        after either of decoded code starts one; elsewhere a routine is only
        proposed if it reads like one and follows a ret, a jmp or 0xFF padding.
        """
        cands = []
        for seg in CODE_SEGS:
            off, limit = 0, 0x8000 if seg == 0 else 0x10000
            boundary = True
            while off < limit:
                i = self.ins.get((seg, off))
                if i is not None:
                    off += i.length
                    boundary = i.kind in TERMINATORS
                    continue
                head = self.block(seg, off, 48)
                if len(head) < 4:
                    break
                if not head.strip(b"\xff"):          # padding: no routine starts in it
                    off += len(head)
                    boundary = True
                    continue
                # Every byte below 0x80 is an ALU opcode, so text decodes as
                # instructions; routines are at least an eighth other opcodes.
                if not boundary and (head[0] == 0xFF or len(head) - len(head.translate(None, LOW)) < len(head) // 8):
                    off += 1
                    continue
                run = self.linear(seg, off, boundary)
                if run is None:
                    off += 1
                    boundary = False
                    continue
                cands.append(run)
                off = run[-1].off + run[-1].length
                boundary = False                    # until it is believed
        return cands

    def table(self, tseg, base, g, start):
        """The candidate routines in the vector table at (tseg, base), whose
        little-endian 16-bit entries name routines of segment g: from the base
        on while the entries are routines, 0, or (a few between) tokens."""
        out, p, n, found, tokens = [], base & 0xFFFF, 0, 0, 0
        while n < 256:
            w = self.rb(tseg, p)
            hi = self.rb(tseg, p + 1)
            if w is None or hi is None:
                break
            w |= hi << 8
            key = (g, w)
            if key in start:
                out.append(key)
                found += 1
            elif key in self.ins:
                found += 1
            elif w != 0:
                tokens += 1              # an entry that names no routine is a token the dispatcher tests
            if tokens > 2 * found + 2:   # mostly tokens: not a table of routines
                break
            p = (p + 2) & 0xFFFF
            n += 1
        return out

    def believe(self, cands):
        """Which candidates connect to decoded code, and how.

        A routine is entered by a call or a jump (the walk follows those), by
        a computed jump to an address the code loads (ld#2 rX,lo,hi ... jmp rX),
        through a vector table that such a dispatch reads (little-endian
        16-bit offsets 2 bytes apart), or it is the caller of two decoded
        routines.
        """
        start = {r[0].addr: r for r in cands}
        why = {}

        def take(key, kind):
            if key in start:
                why.setdefault(key, kind)
        # Callers of decoded routines
        callees = defaultdict(set)
        for run in cands:
            for i in run:
                if i.kind == "call":
                    for t in i.targets:
                        if t in self.entries:
                            callees[run[0].addr].add(t)
        for key, ts in callees.items():
            if len(ts) >= 2:
                take(key, "caller")
        for key in start:
            for lo, hi in self.assume:
                if lo <= key < hi:
                    take(key, "assume")
        # Addresses that decoded code loads, and the vector tables they base
        for ins in sorted(self.ins.values(), key=lambda i: i.addr):
            if ins.data[0] != 0xC1:
                continue
            for kind, v, _ in ins.refs:
                if kind != "addr":
                    continue
                segs = {ins.seg, ins.ds}
                tsegs = set()
                x, jump = ins, None
                for _ in range(14):              # the segment of what it names is often set just after
                    x = self.ins.get(x.next)
                    if x is None:
                        break
                    if x.kind == "indirect":
                        jump = x
                        break
                    if x.kind in ("call", "ret", "reti", "jmp"):
                        break
                    if x.data[0] == 0xDD:
                        tsegs.add(x.data[1])
                    elif x.data[0] in (0xD1, 0xDC):
                        segs.add(x.data[1] if x.data[0] == 0xD1 else None)
                segs.discard(None)
                for g in segs:
                    take((g, v), "load")
                if jump is None or not tsegs:
                    continue
                for tseg in tsegs:
                    best, best_base = [], None
                    for base in (v, v + 1, v - 1, v + 2):
                        got = self.table(tseg, base, jump.seg, start)
                        if len(got) > len(best):
                            best, best_base = got, base
                    if best:
                        self.tables.append((jump.seg, tseg, best_base & 0xFFFF, len(best)))
                        for key in best:
                            take(key, "table")
        return [(start[k], kind) for k, kind in sorted(why.items())]

    def index(self):
        """The calls and the computed jumps, from every instruction."""
        self.calls = defaultdict(list)
        self.indirect = []
        for key in sorted(self.ins):
            ins = self.ins[key]
            if ins.kind == "call":
                for t in ins.targets:
                    self.calls[t].append(key)
                    self.entries.setdefault(t, key)
            elif ins.kind == "indirect":
                self.indirect.append(key)

    def dataflow(self):
        """ld DS,nn in effect at each instruction (None after a call or an unknown)."""
        preds = defaultdict(list)
        for ins in self.ins.values():
            for s in ins.succ:
                if s in self.ins:
                    preds[s].append(ins.addr)
        # Each instruction's value: its own ld DS,nn; unknown after a call (the
        # callee may change DS); otherwise the predecessors' value if they agree.
        out = {}
        work = deque(self.ins)
        while work:
            key = work.popleft()
            ins = self.ins[key]
            prev = out.get(key, _UNKNOWN)
            if ins.kind == "ds":
                v = ins.data[1]
            elif ins.kind in ("call", "indirect", "reti", "dsreg"):
                v = None
            else:
                vals = {out[p] for p in preds[key] if p in out}
                v = vals.pop() if len(vals) == 1 else None
            out[key] = v
            if prev != v:
                for s in ins.succ:
                    if s in self.ins:
                        work.append(s)
        for key, v in out.items():
            self.ins[key].ds = v

    def owners(self):
        """Which function each instruction is in: the routine an entry starts,
        as far as flow reaches without a call."""
        taken = set()

        def take(entry):
            if entry in taken or entry not in self.ins:
                return
            taken.add(entry)
            stack = [entry]
            while stack:
                key = stack.pop()
                ins = self.ins.get(key)
                if ins is None or ins.owner is not None:
                    continue
                ins.owner = entry
                stack.extend(ins.succ)
        for e in sorted(self.entries):
            take(e)
        # What no entry reaches is entered by a computed jump: a run that starts
        # after a ret, a jmp or a gap is a function of its own.
        ends = {i.next: i for i in self.ins.values()}
        for key in sorted(self.ins):
            if self.ins[key].owner is not None:
                continue
            p = ends.get(key)
            if p is None or p.kind in TERMINATORS or p.kind == "indirect":
                self.orphans.add(key)
                self.entries.setdefault(key, "orphan")
                take(key)

    # -- names --------------------------------------------------------------------
    def name(self, seg, off):
        lab = self.labels.get((seg, off))
        if lab:
            return lab[0]
        if (seg, off) in self.entries:
            return f"sub_{seg:02X}_{off:04X}"
        return None

    def find_strings(self, minimum=4):
        out = []
        start = None
        for i, c in enumerate(self.main + b"\x00"):
            if 0x20 <= c < 0x7F:
                if start is None:
                    start = i
            elif start is not None:
                if i - start >= minimum:
                    out.append((ROM_SEG + (start >> 16), start & 0xFFFF, self.main[start:i].decode("ascii")))
                start = None
        self.strings = out
        return out

    def preview(self, seg, off, n=28):
        d = self.block(seg, off, n)
        text = "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in d)
        return text

    def comment(self, ins):
        parts = []
        for kind, a, b in ins.refs:
            if kind == "addr":
                ds = ins.ds if ins.ds is not None else ROM_SEG
                line = f"[{ds:02X}:{a:04X}]"
                d = self.block(ds, a, 12)
                if d and all(0x20 <= c < 0x7F for c in d[:4]):
                    line += f' "{self.preview(ds, a)}"'
                else:
                    line += " " + d.hex(" ")
                parts.append(line)
            elif kind == "ds":
                parts.append(f"DS={a:02X}")
        for s, o in ins.succ:
            nm = self.name(s, o)
            if nm and (s, o) not in ins.targets:
                parts.append(nm)
        return "; ".join(parts)

    def line(self, ins):
        lab = self.name(ins.seg, ins.off)
        if lab is None:
            lab = ""
        else:
            lab = lab + ":"
        ds = "" if ins.ds is None else f"ds{ins.ds:02X} "
        return f"{fmt(ins.seg, ins.off)} {lab:<24} {ins.data.hex(' '):<26} {ds}{ins.text:<30} {self.comment(ins)}".rstrip()

    # -- output -------------------------------------------------------------------
    def write_ghidra(self):
        """The entry points and the annotations the Ghidra project is seeded with."""
        os.makedirs(OUTDIR, exist_ok=True)
        # Data labels must not be disassembled by the seed script: vector tables,
        # string starts and anything named like a table are data.
        # Only label-table addresses are emitted, so only those need the D
        # kind: an unlabelled string or table start is never seeded anyway.
        data = set(self.data)
        data.update((s, o) for s, o, _ in self.strings if (s, o) in self.labels)
        data.update((tseg, first) for _, tseg, first, _ in self.tables if (tseg, first) in self.labels)
        data.difference_update(self.entries)
        with open(ENTRIES, "w", encoding="utf-8") as f:
            for key in sorted(set(self.entries) | set(self.labels) | data):
                if key not in self.ins and key not in self.labels and key not in data:
                    continue
                if key in self.entries:
                    kind = "F"
                elif key in data:
                    kind = "D"
                else:
                    kind = "L"
                f.write(f"{key[0]:02X}:{key[1]:04X} {kind} {self.labels.get(key, ('', ''))[0]}".rstrip() + "\n")
        text = set()
        with open(ANNOTATIONS, "w", encoding="utf-8") as f:
            for ins in sorted(self.ins.values(), key=lambda i: i.addr):
                if ins.ds is None:
                    continue
                for kind, a, _ in ins.refs:
                    if kind == "addr" and self.rb(ins.ds, a) is not None:
                        f.write(f"{ins.seg:02X}:{ins.off:04X} R {ins.ds:02X}:{a:04X}\n")
                        text.add((ins.ds, a))
            for s, o in sorted(text):
                if (s, o) in self.ins:
                    continue
                t = ""
                while len(t) < 80 and o + len(t) <= 0xFFFF:
                    c = self.rb(s, o + len(t))
                    if c is None or not 0x20 <= c < 0x7F:
                        break
                    t += chr(c)
                if len(t) >= 2:
                    f.write(f"{s:02X}:{o:04X} S {t}\n")

    def listing(self):
        os.makedirs(OUTDIR, exist_ok=True)
        keys = sorted(self.ins)
        addrs = keys
        with open(LISTING, "w", encoding="utf-8") as f:
            last_owner = _UNKNOWN
            for key in keys:
                ins = self.ins[key]
                if ins.owner != last_owner:
                    last_owner = ins.owner
                    if last_owner is None:
                        f.write("\n; ---- (code no function claims)\n")
                        f.write(self.line(ins) + "\n")
                        continue
                    o = self.ins.get(last_owner)
                    callers = self.calls.get(last_owner, [])
                    f.write(f"\n; ---- {self.name(*last_owner) or fmt(*last_owner)}")
                    if o is not None:
                        f.write(f"  ({len(o.data)}b entry at {fmt(*last_owner)})")
                    if callers:
                        f.write("  ; called from " + " ".join(fmt(*c) for c in callers[:12]) + (" ..." if len(callers) > 12 else ""))
                    f.write("\n")
                f.write(self.line(ins) + "\n")
        return LISTING


def load(rebuild=False):
    import __main__
    # The cache was written by a run of this file as a script, so its classes
    # were pickled as __main__.Dis and __main__.Ins.
    __main__.Dis, __main__.Ins = Dis, Ins
    if not rebuild and os.path.exists(CACHE):
        with open(CACHE, "rb") as f:
            return pickle.load(f)
    d = Dis()
    d.find_strings()
    t = time.time()
    d.walk([(0, 0x0000), (0, 0x0008)], "reset")
    if d.seeds:
        d.walk(d.seeds, "seed")
    print(f"from reset and seeds: {len(d.ins)} instructions", flush=True)
    rounds = []
    for _ in range(12):
        cands = d.sweep()
        believed = d.believe(cands)
        rounds.append((len(cands), len(believed)))
        if not believed:
            break
        for run, kind in believed:
            for i in run:
                d.ins[i.addr] = i
            d.walk([run[0].addr], kind)
    print("sweep rounds (candidates, believed): " + " ".join(f"({a}, {b})" for a, b in rounds), flush=True)
    d.index()
    d.dataflow()
    d.owners()
    d.tables = sorted(set(d.tables))
    d.write_ghidra()
    d.listing()
    print(f"{len(d.ins)} instructions, {len(d.entries)} functions, {len(d.indirect)} computed jumps, "
          f"{len(d.tables)} vector tables, {time.time() - t:.1f}s -> {LISTING}")
    os.makedirs(OUTDIR, exist_ok=True)
    with open(CACHE, "wb") as f:
        pickle.dump(d, f)
    return d


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    # `dis` rebuilds (about a minute); `dis --cached` reuses hcd.dis.pkl for
    # the query commands, which is what `at`, `func`, `refs`, ... do anyway.
    d = load(rebuild=argv[0] == "dis" and "--cached" not in argv)
    cmd, args = argv[0], [a for a in argv[1:] if not a.startswith("--")]
    if cmd == "dis":
        return 0
    if cmd == "labels":
        for (s, o), (n, c) in sorted(d.labels.items()):
            print(f"{fmt(s, o)} {n:<22} {c}")
    elif cmd == "at":
        seg, off = parse_addr(args[0])
        n = int(args[1], 0) if len(args) > 1 else 40
        key = (seg, off)
        keys = sorted(d.ins)
        i = bisect.bisect_left(keys, key)
        for k in keys[i:i + n]:
            print(d.line(d.ins[k]))
        if key not in d.ins:
            print(f"(not decoded as an instruction; {len(d.ins)} known)")
    elif cmd == "func":
        seg, off = parse_addr(args[0])
        key = (seg, off)
        ins = d.ins.get(key)
        if ins is None:
            print("not decoded")
            return 1
        entry = ins.owner
        if entry is None:
            print("no function claims it")
            return 1
        print(f"; {d.name(*entry) or fmt(*entry)}  entry {fmt(*entry)}  found by: {d.entries.get(entry)}")
        for k in sorted(d.ins):
            i = d.ins[k]
            if i.owner == entry:
                print(d.line(i))
    elif cmd == "xref" or cmd == "refs":
        seg, off = parse_addr(args[0])
        key = (seg, off)
        for ins in sorted(d.ins.values(), key=lambda i: i.addr):
            hit = key in ins.targets or key in ins.succ
            for kind, a, b in ins.refs:
                if kind == "addr" and a == off and (ins.seg, ins.ds) != (None, None) and seg in (ins.seg, ins.ds):
                    hit = True
                if kind == "seg" and a == seg:
                    hit = True
            if hit:
                print(d.line(ins))
        if cmd == "refs":
            lo, hi = off & 0xFF, off >> 8
            rom = d.main
            le = [i for i in range(len(rom) - 1) if rom[i] == lo and rom[i + 1] == hi]
            be = [i for i in range(len(rom) - 1) if rom[i] == hi and rom[i + 1] == lo]
            for order, hits in (("little-endian word (a vector table entry, or a ld#2 immediate)", le), ("big-endian word", be)):
                shown = 0
                for i in hits:
                    if shown >= 24:
                        print(f"   ... {len(hits) - shown} more")
                        break
                    p = (ROM_SEG + (i >> 16), i & 0xFFFF)
                    prev = d.ins.get((p[0], p[1] - 1))
                    note = ""
                    if prev is not None and prev.data[0] == 0xC1:
                        note = "  (the immediate of that ld#2)"
                    print(f"   {order} at {fmt(*p)}{note}")
                    shown += 1
    elif cmd == "calls":
        seg, off = parse_addr(args[0])
        ins = d.ins.get((seg, off))
        entry = ins.owner if ins else None
        if entry is None:
            print("no function claims it")
            return 1
        count = defaultdict(int)
        for i in d.ins.values():
            if i.owner == entry:
                for t in i.targets:
                    count[t] += 1
        for t, n in sorted(count.items()):
            print(f"{fmt(*t)} x{n}  {d.name(*t) or ''}")
    elif cmd == "callers":
        seg, off = parse_addr(args[0])
        depth = int(args[1], 0) if len(args) > 1 else 4
        level, seen = {(seg, off)}, set()
        for n in range(depth):
            nxt, lines = set(), []
            for e in sorted(level):
                if e in seen:
                    continue
                seen.add(e)
                sites = d.calls.get(e, [])
                ents = sorted({d.ins[s].owner for s in sites if s in d.ins and d.ins[s].owner})
                lines.append(f"   {fmt(*e)}  ({len(sites)} call sites) from " + " ".join(fmt(*k) for k in ents))
                nxt.update(ents)
            if not lines:
                break
            print(f"depth {n}:")
            print("\n".join(lines))
            level = nxt - seen
            if not level:
                break
    elif cmd == "str":
        pat = re.compile(" ".join(args), re.I)
        for s, o, text in d.strings:
            if pat.search(text):
                i = text.lower().find(args[0].lower())
                show = text[max(0, i - 30):i + 70]
                print(f"{fmt(s, o)} {len(text):4} {show!r}")
    elif cmd == "io":
        for ins in sorted(d.ins.values(), key=lambda i: i.addr):
            if any(k == "io" for k, _, _ in ins.refs) or ins.text.startswith("ld PORT"):
                print(d.line(ins))
    elif cmd == "tables":
        for g, tseg, toff, size in d.tables:
            words = [d.main[((tseg - ROM_SEG) << 16) + toff + k] | d.main[((tseg - ROM_SEG) << 16) + toff + k + 1] << 8 for k in range(0, size, 2)]
            print(f"{fmt(tseg, toff)}: {len(words)} entries into {g:02X}: " + " ".join(f"{w:04X}" for w in words))
    elif cmd == "bytes":
        seg, off = parse_addr(args[0])
        n = int(args[1], 0) if len(args) > 1 else 64
        for i in range(0, n, 16):
            b = d.block(seg, off + i, 16)
            print(f"{fmt(seg, off + i)}  {b.hex(' '):<48} {d.preview(seg, off + i, 16)}")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

