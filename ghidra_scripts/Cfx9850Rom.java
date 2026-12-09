// CFX-9850GB Plus ROM analysis for ti-link, with the HCD62121 processor module
// (github.com/qufb/HCD62121, installed by Install-HCD62121.cmd).
//
// As a preScript: Cfx9850Rom.java seed <entries file> <cpu rom>
//   adds the CPU's internal ROM (MAME's hcd62121.bin) and the RAM to the
//   program, then disassembles and makes functions at the entry points listed
//   in the file (one "SEG:OFF F|L|D name" a line, from tools/hcd62121_dis.py
//   entries), before auto-analysis follows them.  D marks data (vector tables,
//   strings) that must not be disassembled.
// As a postScript: Cfx9850Rom.java fixup [annotations file]
//   corrects the target of every call and jump that follows a `ld CS,nn`: the
//   Sleigh spec resolves them in the segment they sit in, but the CPU fetches
//   them from the new one. Applies the annotations (tools/hcd62121_dis.py
//   annotate: "SEG:OFF R DS:ADDR" data references, "SEG:OFF S text" strings,
//   "SEG:OFF ; comment"), then re-analyzes.
// As a postScript: Cfx9850Rom.java export <out dir>
//   writes <program>.lst (listing with xrefs) and <program>.c (decompiled
//   functions).
// As a postScript: Cfx9850Rom.java pcode <SEG:OFF> [count]
//   prints the instructions and their raw p-code, to check the Sleigh spec.
// As a postScript: Cfx9850Rom.java info
//   prints the memory blocks, the address space and counts.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class Cfx9850Rom extends GhidraScript {
    // Where the CPU sees things: the ROM is segments 20 to 2F (the loader put
    // it at 0x200000), the CPU's internal ROM is segment 0, the video RAM (with
    // the stack) segment 08, RAM segments 40 and 41.
    static final long CPU_ROM = 0x000000L, CPU_ROM_SIZE = 0x8000L;
    static final long VIDEO_RAM = 0x080000L, VIDEO_RAM_SIZE = 0x800L;
    // CFX-9850GB Plus RAM: 0x400000-0x40F7FF, the 2 KB display at
    // 0x40F800-0x40FFFF, and 0x410000-0x41FFFF (MAME's cfx9850gb_mem).
    static final long RAM_LOW = 0x400000L, RAM_LOW_SIZE = 0xF800L;
    static final long DISPLAY_ALIAS = 0x40F800L, DISPLAY_ALIAS_SIZE = 0x800L;
    static final long RAM_HIGH = 0x410000L, RAM_HIGH_SIZE = 0x10000L;
    // The older CFX-9850G has 32 KB of RAM at 40:0000 and the display at
    // 60:0000 only (MAME's cfx9850_mem); its ROM is 512 KB (segments 20-27).
    static final long RAM_G = 0x400000L, RAM_G_SIZE = 0x8000L;
    // The CFX-9850G maps the same 2 KB display again at 0x600000 (mirror
    // 0xF800); the GB Plus's service-test menu still far-jumps to 60:0000, so
    // keep that address available for the analysis.
    static final long DISPLAY_RAM = 0x600000L, DISPLAY_RAM_SIZE = 0x800L;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String mode = args.length > 0 ? args[0] : "info";
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        switch (mode) {
            case "info": {
                println("language " + currentProgram.getLanguageID() + ", space " + space + " size 0x" + Long.toHexString(space.getSize())
                    + ", type " + space.getType());
                for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                    println(String.format("block %-20s %s-%s len 0x%x r=%b w=%b x=%b initialized=%b", b.getName(), b.getStart(), b.getEnd(),
                        b.getSize(), b.isRead(), b.isWrite(), b.isExecute(), b.isInitialized()));
                }
                println(currentProgram.getListing().getNumInstructions() + " instructions, "
                    + currentProgram.getFunctionManager().getFunctionCount() + " functions");
                break;
            }
            case "seed": {
                addMemory(args.length > 2 ? args[2] : null);
                int functions = 0, labels = 0;
                try (var r = new BufferedReader(new FileReader(args[1]))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        line = line.split("#", 2)[0].trim();
                        if (line.isEmpty()) continue;
                        String[] p = line.split("\\s+", 3);
                        Address a = A(p[0]);
                        if (p[1].equals("D")) {
                            // Data (vector table, string, ...): label it, but never
                            // decode it as code.  The entry file marks these so the
                            // seed cannot turn tables into bogus instructions.
                            if (p.length > 2 && !p[2].startsWith("sub_")) createLabel(a, p[2], true);
                            labels++;
                            continue;
                        }
                        disassemble(a);
                        if (p[1].equals("F")) {
                            if (getFunctionAt(a) == null) createFunction(a, null);
                            functions++;
                        } else {
                            labels++;
                        }
                        if (p.length > 2 && !p[2].startsWith("sub_")) {
                            createLabel(a, p[2], true);
                        }
                        if ((functions + labels) % 20000 == 0) monitor.checkCancelled();
                    }
                }
                println("seeded " + functions + " functions and " + labels + " labels");
                println(currentProgram.getListing().getNumInstructions() + " instructions after seeding");
                break;
            }
            case "fixup": {
                // ld CS,nn is D1 nn: the instruction after it is fetched from offset
                // (address + 2) in the NEW segment (the IP keeps counting), which the
                // Sleigh spec cannot express.  Read that target from the ROM and
                // disassemble there, then link the ld CS to it.
                int fixed = 0, callsMade = 0;
                List<long[]> flowAt = new ArrayList<>();
                List<Boolean> calls = new ArrayList<>();
                InstructionIterator it = currentProgram.getListing().getInstructions(true);
                while (it.hasNext()) {
                    Instruction cs = it.next();
                    byte[] b = cs.getBytes();
                    if (b.length != 2 || (b[0] & 0xff) != 0xD1) continue;
                    long seg = b[1] & 0xff;
                    long noff = (cs.getAddress().getOffset() + 2) & 0xffff;
                    Address flowAddr = toAddr((seg << 16) | noff);
                    byte[] fb = new byte[3];
                    try {
                        if (currentProgram.getMemory().getBytes(flowAddr, fb) != 3) continue;
                    } catch (Exception e) { continue; }
                    int op = fb[0] & 0xff;
                    boolean isCall = op == 0x8A || (op & 0xf8) == 0xA8;
                    boolean isJump = op == 0x88 || (op & 0xf8) == 0xA0 || op == 0xBB || op == 0xBF;
                    // A thunk that switches segment and immediately returns is
                    // common (1,406 of the 2,646 ld CS sites in the GB Plus ROM):
                    // `ld CS,nn` at the target's `ret`/`reti`, not a call or jump.
                    // Without the flow reference the decompiler walks off the end
                    // of the old segment and, for two segment-23 routines, dies.
                    boolean isReturn = op == 0x9F || op == 0x9E;
                    if (!isCall && !isJump && !isReturn) continue;
                    long off = ((fb[1] & 0xff) << 8) | (fb[2] & 0xff);
                    Reference flowRef = currentProgram.getReferenceManager().addMemoryReference(cs.getAddress(), flowAddr,
                        RefType.FALL_THROUGH, SourceType.USER_DEFINED, -1);
                    // The instruction's own fall-through points at the next byte in
                    // the old segment; make the new-segment flow primary so the
                    // decompiler follows the ld CS, not the stale address.
                    if (flowRef != null) currentProgram.getReferenceManager().setPrimary(flowRef, true);
                    flowAt.add(new long[] { seg, noff, off });
                    calls.add(isCall);
                    fixed++;
                }
                for (int i = 0; i < flowAt.size(); i++) {
                    long seg = flowAt.get(i)[0], noff = flowAt.get(i)[1], off = flowAt.get(i)[2];
                    Address flowAddr = toAddr((seg << 16) | noff);
                    disassemble(flowAddr);
                    if (calls.get(i)) {
                        Address t = toAddr((seg << 16) | off);
                        if (getFunctionAt(t) == null) { createFunction(t, null); callsMade++; }
                    }
                }
                println("ld CS fixups: " + fixed + " (" + callsMade + " call targets made functions)");
                if (args.length > 1) annotate(args[1]);
                analyzeChanges(currentProgram);
                break;
            }
            case "annotate": {
                annotate(args[1]);
                analyzeChanges(currentProgram);
                break;
            }
            case "export": {
                Path out = Path.of(args[1]);
                Files.createDirectories(out);
                String stem = currentProgram.getName().replaceAll("\\.[a-z0-9]+$", "");
                try (var lst = new PrintWriter(Files.newBufferedWriter(out.resolve(stem + ".lst")))) {
                    for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
                        Address a = ins.getAddress();
                        Function f = getFunctionAt(a);
                        if (f != null) lst.printf("%n; ---- function %s%n", f.getName());
                        var sym = getSymbolAt(a);
                        if (sym != null) {
                            StringBuilder from = new StringBuilder();
                            for (Reference r : getReferencesTo(a)) {
                                if (from.length() > 200) { from.append(" ..."); break; }
                                from.append(' ').append(r.getFromAddress()).append('/').append(r.getReferenceType().getName());
                            }
                            lst.printf("%s:%s%n", sym.getName(), from.length() > 0 ? "   ; from" + from : "");
                        }
                        StringBuilder bytes = new StringBuilder();
                        for (byte b : ins.getBytes()) bytes.append(String.format("%02x", b & 0xff));
                        StringBuilder refs = new StringBuilder();
                        for (Reference r : ins.getReferencesFrom()) refs.append(' ').append(r.getToAddress());
                        lst.printf("  %s  %-10s %s%s%n", a, bytes, ins, refs.length() > 0 ? "   ;" + refs : "");
                    }
                }
                println(stem + ": " + currentProgram.getFunctionManager().getFunctionCount() + " functions, "
                    + currentProgram.getListing().getNumInstructions() + " instructions");
                break;
            }
            case "decomp": {
                Path out = Path.of(args[1]);
                Files.createDirectories(out);
                Address lo = A(args[2]), hi = A(args[3]);
                String name = args.length > 4 ? args[4] : "decomp";
                var d = new DecompInterface();
                d.openProgram(currentProgram);
                int done = 0, failed = 0;
                try (var c = new PrintWriter(Files.newBufferedWriter(out.resolve(name + ".c")))) {
                    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                        if (f.getEntryPoint().compareTo(lo) < 0 || f.getEntryPoint().compareTo(hi) >= 0) continue;
                        // 90 s: the DSIZE-driven q/t loops are real loops now, the
                        // segment-switch return thunks add calls, and a few large
                        // routines (e.g. the 9850G's 20:E280) need more than 30 s.
                        var r = d.decompileFunction(f, 90, monitor);
                        c.printf("// %s @ %s%n", f.getName(), f.getEntryPoint());
                        if (r.decompileCompleted()) {
                            c.println(r.getDecompiledFunction().getC());
                            done++;
                        } else {
                            c.println("// decompile failed: " + r.getErrorMessage());
                            // Keep the routine readable in the export even when the
                            // native decompiler cannot handle it.
                            Address a = f.getEntryPoint();
                            Address end = f.getBody().getMaxAddress();
                            while (a.compareTo(end) <= 0) {
                                Instruction ins = getInstructionAt(a);
                                if (ins == null) { a = a.add(1); continue; }
                                c.printf("//   %s  %s%n", a, ins);
                                a = ins.getMaxAddress().add(1);
                            }
                            failed++;
                        }
                    }
                }
                println("decompiled " + done + " functions (" + failed + " failed) -> " + out.resolve(name + ".c"));
                break;
            }
            case "pcode": {
                // pcode <addr> [count]: the raw p-code of the next instructions,
                // for checking the Sleigh against MAME's semantics.
                InstructionIterator it = currentProgram.getListing().getInstructions(A(args[1]), true);
                int n = args.length > 2 && !args[2].isBlank() ? Integer.decode(args[2]) : 1;
                while (it.hasNext() && n-- > 0) {
                    Instruction ins = it.next();
                    println(ins.getAddress() + "  " + ins);
                    for (PcodeOp op : ins.getPcode()) println("    " + op);
                }
                break;
            }
            case "funcinfo": {
                // funcinfo <lo> <hi>: properties and callers, to diagnose a
                // function the decompiler cannot handle.
                Address lo = A(args[1]), hi = A(args[2]);
                for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                    if (f.getEntryPoint().compareTo(lo) < 0 || f.getEntryPoint().compareTo(hi) >= 0) continue;
                    println(f.getName() + " @ " + f.getEntryPoint()
                        + " body=" + f.getBody().getNumAddresses()
                        + " thunk=" + f.isThunk() + " inline=" + f.isInline()
                        + " noreturn=" + f.hasNoReturn()
                        + " cc=" + f.getCallingConventionName()
                        + " sig=" + f.getSignature());
                    for (Function c : f.getCallingFunctions(monitor)) println("  caller " + c.getName() + " @ " + c.getEntryPoint());
                    for (Function c : f.getCalledFunctions(monitor)) println("  calls  " + c.getName() + " @ " + c.getEntryPoint());
                }
                break;
            }
            case "probe": {
                // probe <function> <instruction> <hex>: replace one instruction's
                // bytes, decompile the function, print the result and restore.
                // Run with headless -readOnly so the experiment is not saved.
                Address fnAddr = A(args[1]);
                Address at = A(args[2]);
                Function f = getFunctionAt(fnAddr);
                if (f == null) { println("no function at " + fnAddr); break; }
                Instruction ins = getInstructionAt(at);
                if (ins == null) { println("no instruction at " + at); break; }
                byte[] old = ins.getBytes();
                byte[] neu = new byte[old.length];
                java.util.Arrays.fill(neu, (byte) 0xff);
                String hex = args[3].replaceAll("\\s+", "");
                for (int i = 0; i < neu.length && i * 2 + 1 < hex.length(); i++) {
                    neu[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
                }
                clearListing(at, at.add(old.length - 1));
                setBytes(at, neu);
                disassemble(at);
                var d = new DecompInterface();
                d.openProgram(currentProgram);
                var r = d.decompileFunction(f, 30, monitor);
                println("probe " + args[3] + " at " + at + ": "
                    + (r.decompileCompleted() ? "OK" : r.getErrorMessage()));
                if (r.decompileCompleted()) println(r.getDecompiledFunction().getC());
                clearListing(at, at.add(neu.length - 1));
                setBytes(at, old);
                disassemble(at);
                break;
            }
            default:
                println("modes: info | seed <file> [cpu rom] | fixup [file] | annotate <file> | export <dir> | decomp <dir> <lo> <hi> [name] | pcode <addr> [count] | funcinfo <lo> <hi> | probe <fn> <addr> <hex>");
        }
    }

    /** "0x200028", "200028" or "20:0028" to an address. */
    Address A(String s) {
        s = s.toLowerCase();
        if (s.startsWith("0x")) s = s.substring(2);
        if (s.contains(":")) {
            String[] p = s.split(":");
            return toAddr((Long.parseLong(p[0], 16) << 16) | Long.parseLong(p[1], 16));
        }
        return toAddr(Long.parseLong(s, 16));
    }

    void addMemory(String cpuRom) throws Exception {
        Memory mem = currentProgram.getMemory();
        // 512 KB (segments 20-27) is the CFX-9850G map; 1 MB (20-2F) is the
        // GB Plus.  Select the RAM/display layout from the imported ROM size.
        MemoryBlock romBlock = mem.getBlock(toAddr(0x200000L));
        boolean gbPlus = romBlock == null || romBlock.getSize() > 0x80000L;
        println("image layout: " + (gbPlus ? "CFX-9850GB Plus (1 MB)" : "CFX-9850G (512 KB)"));
        if (mem.getBlock(toAddr(CPU_ROM)) == null) {
            // The CPU's internal ROM is MAME's hcd62121.bin, beside the calculator's ROM.
            File dir = new File(getProgramFile().getAbsolutePath()).getParentFile();
            File cpu = cpuRom != null ? new File(cpuRom) : new File(dir, "../CFX-9850G/hcd62121.bin");
            byte[] bytes;
            try (var in = new FileInputStream(cpu)) { bytes = in.readAllBytes(); }
            MemoryBlock b = mem.createInitializedBlock("cpu_rom", toAddr(CPU_ROM), CPU_ROM_SIZE, (byte) 0xff, monitor, false);
            mem.setBytes(toAddr(CPU_ROM), bytes);
            b.setRead(true); b.setWrite(false); b.setExecute(true);
            println("cpu_rom: " + bytes.length + " bytes from " + cpu);
        }
        if (mem.getBlock(toAddr(VIDEO_RAM)) == null) {
            MemoryBlock b = mem.createUninitializedBlock("video_ram", toAddr(VIDEO_RAM), VIDEO_RAM_SIZE, false);
            b.setRead(true); b.setWrite(true); b.setExecute(true);   // the stack is here, 08:02FF down
            if (gbPlus) {
                b = mem.createUninitializedBlock("ram_low", toAddr(RAM_LOW), RAM_LOW_SIZE, false);
                b.setRead(true); b.setWrite(true); b.setExecute(true);
                b = mem.createUninitializedBlock("display_alias", toAddr(DISPLAY_ALIAS), DISPLAY_ALIAS_SIZE, false);
                b.setRead(true); b.setWrite(true); b.setExecute(true);   // 40:F800, the display the backup fills
                b = mem.createUninitializedBlock("ram_high", toAddr(RAM_HIGH), RAM_HIGH_SIZE, false);
                b.setRead(true); b.setWrite(true); b.setExecute(true);
            } else {
                b = mem.createUninitializedBlock("ram", toAddr(RAM_G), RAM_G_SIZE, false);
                b.setRead(true); b.setWrite(true); b.setExecute(true);   // 32 KB at 40:0000
            }
        }
        if (mem.getBlock(toAddr(DISPLAY_RAM)) == null) {
            MemoryBlock b = mem.createUninitializedBlock("display_ram", toAddr(DISPLAY_RAM), DISPLAY_RAM_SIZE, false);
            b.setRead(true); b.setWrite(true); b.setExecute(true);   // 60:0000 is the service-test jump target
        }
        // Navigation aids for the display and video buffers (MAME's memory map).
        if (gbPlus && getSymbolAt(toAddr(DISPLAY_ALIAS)) == null)
            createLabel(toAddr(DISPLAY_ALIAS), "display_40F800", true);
        if (getSymbolAt(toAddr(DISPLAY_RAM)) == null) createLabel(toAddr(DISPLAY_RAM), "display_60_0000", true);
        if (getSymbolAt(toAddr(VIDEO_RAM)) == null) createLabel(toAddr(VIDEO_RAM), "video_ram_08_0000", true);
        MemoryBlock rom = mem.getBlock(toAddr(0x200000L));
        if (rom != null && !rom.getName().equals("rom")) {
            rom.setName("rom");
            rom.setRead(true); rom.setWrite(false); rom.setExecute(true);
        }
    }

    void annotate(String file) throws Exception {
        ReferenceManager rm = currentProgram.getReferenceManager();
        int refs = 0, strings = 0, comments = 0;
        DataType str = new StringDataType();
        try (var r = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.isBlank()) continue;
                String[] p = line.split(" ", 3);
                Address from = A(p[0]);
                if (p[1].equals("R")) {
                    Address to = A(p[2].split("\\s+", 2)[0]);
                    if (getInstructionAt(from) == null) disassemble(from);
                    if (getInstructionAt(from) != null) {
                        rm.addMemoryReference(from, to, RefType.DATA, SourceType.USER_DEFINED, 0);
                        refs++;
                    }
                } else if (p[1].equals("S")) {
                    String text = p.length > 2 ? p[2] : "";
                    if (text.length() > 1) {
                        clearListing(from, from.add(text.length() - 1L));
                        DataUtilities.createData(currentProgram, from, str, text.length(), false,
                            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                        strings++;
                    }
                } else if (p[1].equals(";")) {
                    if (getInstructionAt(from) == null) disassemble(from);
                    setEOLComment(from, p.length > 2 ? p[2] : "");
                    comments++;
                }
                if ((refs + strings) % 5000 == 0) monitor.checkCancelled();
            }
        }
        println("annotations: " + refs + " data references, " + strings + " strings, " + comments + " comments");
    }
}
