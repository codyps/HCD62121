// Cross-segment fixup for the Hitachi HCD62121.
//
// The CPU fetches the instruction after `ld CS,nn` from offset (address + 2)
// in the NEW code segment; the IP keeps counting.  The Sleigh spec can only
// express the new CS register value, so Ghidra otherwise follows the next byte
// in the old segment.  This analyzer runs in the instruction phase just before
// function creation, reads the real target from the new segment, makes that
// fall-through the primary flow reference and disassembles there.
//
// It handles the access-point shapes the ROMs use: `call`, `jmp`, `ret` and
// `reti` at the new target.  The same fixup is in Cfx9850Rom.java's `fixup`
// mode; this pass makes it part of normal analysis.
package hcd62121;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.List;

public class Hcd62121SegmentFixupAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "HCD62121 Cross-Segment Fixup";
    private static final String DESCRIPTION =
        "Links the instruction after ld CS,nn to the new code segment and " +
        "disassembles there.  Handles the call/jmp/ret/reti access points.";

    private static final class Fixup {
        final Address flow;
        final Address callTarget;

        Fixup(Address flow, Address callTarget) {
            this.flow = flow;
            this.callTarget = callTarget;
        }
    }

    public Hcd62121SegmentFixupAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        // The instruction phase has disassembled the normal code by priority 2;
        // run just before function creation (priority 4) so the new-segment
        // calls are followed and their targets become functions.
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.before());
        setDefaultEnablement(true);
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program.getLanguageID().getIdAsString().startsWith("HCD62121");
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        // Scan the whole loaded image, not just the set the analysis phase
        // passes in: the ld CS sites sit in code that earlier phases already
        // disassembled, and the function-phase set is only the new addresses.
        AddressSetView scope = program.getMemory().getLoadedAndInitializedAddressSet();

        List<Fixup> fixups = new ArrayList<>();
        int added = 0, already = 0, skipped = 0, scanned = 0, candidates = 0;

        // Collect first: disassembling while iterating the listing would
        // invalidate the instruction iterator.
        InstructionIterator it = program.getListing().getInstructions(scope, true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            scanned++;
            byte[] b;
            try {
                b = ins.getBytes();
            } catch (MemoryAccessException e) {
                skipped++;
                continue;
            }
            if (b.length != 2 || (b[0] & 0xff) != 0xD1) {
                continue;
            }
            candidates++;
            long seg = b[1] & 0xff;
            long noff = (ins.getAddress().getOffset() + 2) & 0xffff;
            Address flow = program.getAddressFactory().getDefaultAddressSpace()
                .getAddress((seg << 16) | noff);

            byte[] fb = new byte[3];
            try {
                if (program.getMemory().getBytes(flow, fb) != 3) {
                    skipped++;
                    continue;
                }
            } catch (MemoryAccessException e) {
                // The diagnostic segments 80/A0/C0/E0 have no memory block.
                skipped++;
                continue;
            }
            int op = fb[0] & 0xff;
            boolean isCall = op == 0x8A || (op & 0xf8) == 0xA8;
            boolean isJump = op == 0x88 || (op & 0xf8) == 0xA0 || op == 0xBB || op == 0xBF;
            boolean isReturn = op == 0x9F || op == 0x9E;
            if (!isCall && !isJump && !isReturn) {
                skipped++;
                continue;
            }

            long off = ((fb[1] & 0xff) << 8) | (fb[2] & 0xff);
            Address callTarget = isCall
                ? program.getAddressFactory().getDefaultAddressSpace().getAddress((seg << 16) | off)
                : null;
            if (link(program, ins.getAddress(), flow)) {
                added++;
            } else {
                already++;
            }
            // Keep already-linked sites too: the link may be present from an
            // earlier pass while the call target still has no function.
            fixups.add(new Fixup(flow, callTarget));
        }

        int disassembled = 0, functions = 0;
        if (!fixups.isEmpty()) {
            Disassembler disassembler = Disassembler.getDisassembler(program, monitor, null);
            for (Fixup f : fixups) {
                monitor.checkCancelled();
                if (!disassembler.disassemble(f.flow, null).isEmpty()) {
                    disassembled++;
                }
                if (f.callTarget != null) {
                    disassembler.disassemble(f.callTarget, null);
                    if (program.getFunctionManager().getFunctionAt(f.callTarget) == null) {
                        try {
                            AddressSet body = new AddressSet(f.callTarget, f.callTarget);
                            program.getFunctionManager().createFunction(null, f.callTarget,
                                body, SourceType.ANALYSIS);
                            functions++;
                        } catch (Exception e) {
                            log.appendException(e);
                        }
                    }
                }
            }
        }

        log.appendMsg(NAME + ": scanned " + scanned + " instructions, "
            + candidates + " ld CS sites; linked " + added + " new flows ("
            + disassembled + " disassembled, " + functions + " functions, "
            + already + " already linked, " + skipped + " skipped)");
        return true;
    }

    /**
     * Make {@code to} the primary fall-through of {@code from}.
     *
     * @return true if a new reference was added, false if it already existed
     */
    private static boolean link(Program program, Address from, Address to) {
        ReferenceManager refs = program.getReferenceManager();
        for (Reference r : refs.getReferencesFrom(from)) {
            if (to.equals(r.getToAddress()) && r.getReferenceType().isFlow()) {
                refs.setPrimary(r, true);
                return false;
            }
        }
        Reference ref = refs.addMemoryReference(from, to, RefType.FALL_THROUGH,
            SourceType.ANALYSIS, -1);
        if (ref != null) {
            refs.setPrimary(ref, true);
            return true;
        }
        return false;
    }
}
