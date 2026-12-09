# Analysis tools

These are the tools used for the CFX-9850 family with this processor module.
They are not needed to use the module, but they show how to seed, repair and
export a Ghidra project for an HCD62121 image.

No ROMs are included. The CFX-9850 images are CASIO firmware; the images,
hashes and the full analysis are in
[codyps/calc-link](https://github.com/codyps/calc-link/tree/master/ti-link/references/casio-9850).
The tools are provided under the repository's MIT license.

## `hcd62121_dis.py`

A standalone Python 3 disassembler and flow walker. It starts from reset,
follows calls, jumps and the `ld CS,nn` access points, resolves the vector
tables, proposes unreached code with a linear sweep, and writes a listing plus
the Ghidra seed files. It can also answer queries without Ghidra:

```
python tools/hcd62121_dis.py dis                 # listing + hcd.entries.txt + hcd.annotations.txt
python tools/hcd62121_dis.py at 22:25EC [N]      # N instructions from an address
python tools/hcd62121_dis.py func 22:25EC        # the function containing an address
python tools/hcd62121_dis.py refs 22:25EC        # who names an address
python tools/hcd62121_dis.py callers 22:25EC [N] # call graph up from an address
python tools/hcd62121_dis.py str Receive         # strings containing text
python tools/hcd62121_dis.py io                  # IN0/PORT accesses
python tools/hcd62121_dis.py tables              # the vector tables it found
python tools/hcd62121_dis.py bytes 22:25E0 64    # hex dump
python tools/hcd62121_dis.py labels              # the labels file, as used
```

By default it looks for the CFX-9850GB Plus image at
`tools/rom/CFX-9850GBPlus/r27v802d-34.lsi2` and the CPU ROM at
`tools/rom/CFX-9850G/hcd62121.bin`, and writes to `tools/out`. The `HCD_MAIN`,
`HCD_CPU`, `HCD_OUT` and `HCD_LABELS` environment variables override those
paths; that is how the 512 KB CFX-9850G images are analysed:

```
HCD_MAIN=cfx9850.bin
HCD_CPU=hcd62121.bin
HCD_OUT=out-9850g
HCD_LABELS=tools/hcd62121-9850g.labels
python tools/hcd62121_dis.py dis
```

`hcd62121.labels` is the CFX-9850GB Plus seed/name file and
`hcd62121-9850g.labels` the 512 KB CFX-9850G one. Both are examples of the
format: `SEG:OFF name`, plus `seed`, `assume` and `data` directives.

## `ghidra_scripts/Cfx9850Rom.java`

A Ghidra headless script. Put it on the script path, or pass
`-scriptPath ghidra_scripts`. It expects the calculator ROM imported at base
`0x200000` with `HCD62121:BE:16:default`; it adds the CPU's internal ROM at
`00:0000`, the video RAM at `08:0000`, and the calculator RAM/display blocks
selected from the ROM size.

Modes:

- `seed <entries file> <cpu rom>` — disassemble and create functions at the
  entry points from `hcd62121_dis.py dis`.
- `fixup [annotations file]` — correct every `call`/`jmp`/`ret`/`reti` that
  follows a `ld CS,nn`: the CPU fetches it from the new segment, while the
  Sleigh spec resolves it in the old one. This is the part most useful to
  other HCD62121 images. It also applies the data references and strings from
  `hcd62121_dis.py annotate`.
- `export <out dir>` — write the listing and decompile every function.
- `pcode <SEG:OFF> [n]`, `info`, `funcinfo <lo> <hi>`, `probe <fn> <addr>
  <hex>` — inspection and debugging helpers.

A typical run:

```
analyzeHeadless <project> <name> \
  -import cfx9850gb.bin -loader BinaryLoader -loader-baseAddr 0x200000 \
  -processor HCD62121:BE:16:default -scriptPath ghidra_scripts \
  -preScript Cfx9850Rom.java seed hcd.entries.txt hcd62121.bin \
  -postScript Cfx9850Rom.java fixup hcd.annotations.txt \
  -postScript Cfx9850Rom.java export out
```

The `decomp` export includes the assembly listing for any routine that the
native decompiler cannot handle, so a failed routine is still readable.

## Cross-segment analyzer

The module also ships `hcd62121.Hcd62121SegmentFixupAnalyzer` in
`src/main/java`. `Build-HCD62121.ps1` compiles it into `lib/HCD62121.jar`, and
Ghidra runs it automatically just before function creation. It performs the
same link fixup as `Cfx9850Rom.java fixup`, so the headless `fixup` step is
only needed for existing projects or a repeat pass. Disable it under
Analysis -> Options if a project needs the old flow.
