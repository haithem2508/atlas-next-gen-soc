// ExportAnalysis.java — Atlas RE headless export script.
//
// Runs under Ghidra's analyzeHeadless after auto-analysis and writes ONE JSON
// file describing the imported program: functions (with decompiled C and
// disassembly), memory blocks, raw syscall sites, imported/external symbols,
// and architecture info.
//
// The script intentionally emits only *structural facts*. All enrichment —
// mapping syscall numbers to names, capability/kernel heuristics, IOC
// extraction, diagram generation — happens in re_api.py (Python), which is far
// easier to iterate on than a Ghidra Java script.
//
// Usage (from re_api.py):
//   analyzeHeadless <proj> <name> -import <sample> \
//       -scriptPath <ghidra_scripts> -postScript ExportAnalysis.java <out.json> \
//       [maxFuncs] [maxDecompChars] [maxInsnsPerFunc]
//
// @category Atlas
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.lang.Register;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolIterator;

import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

public class ExportAnalysis extends GhidraScript {

    // ── tiny JSON writer (no external deps) ──────────────────────────────────
    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n");  break;
                case '\r': b.append("\\r");  break;
                case '\t': b.append("\\t");  break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }
    private static String q(String s) { return "\"" + esc(s) + "\""; }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("ExportAnalysis: missing output path argument");
            return;
        }
        String outPath        = args[0];
        int maxFuncs          = args.length > 1 ? parseInt(args[1], 600)   : 600;
        int maxDecompChars    = args.length > 2 ? parseInt(args[2], 12000) : 12000;
        int maxInsnsPerFunc   = args.length > 3 ? parseInt(args[3], 800)   : 800;

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();

        StringBuilder json = new StringBuilder(1 << 20);
        json.append("{\n");

        // ── meta ─────────────────────────────────────────────────────────────
        String procName = currentProgram.getLanguage().getProcessor().toString();
        int ptrBits = currentProgram.getDefaultPointerSize() * 8;
        Address entry = null;
        ghidra.program.model.address.AddressIterator entryIt =
                currentProgram.getSymbolTable().getExternalEntryPointIterator();
        if (entryIt.hasNext()) entry = entryIt.next();

        json.append("  \"meta\": {")
            .append("\"program\":").append(q(currentProgram.getName())).append(",")
            .append("\"format\":").append(q(currentProgram.getExecutableFormat())).append(",")
            .append("\"processor\":").append(q(procName)).append(",")
            .append("\"pointer_bits\":").append(ptrBits).append(",")
            .append("\"compiler\":").append(q(String.valueOf(currentProgram.getCompiler()))).append(",")
            .append("\"image_base\":").append(q(currentProgram.getImageBase().toString())).append(",")
            .append("\"entry\":").append(q(entry != null ? entry.toString() : "")).append(",")
            .append("\"function_count\":").append(fm.getFunctionCount())
            .append("},\n");

        // ── memory blocks (the memory map) ────────────────────────────────────
        json.append("  \"memory_blocks\": [\n");
        MemoryBlock[] blocks = currentProgram.getMemory().getBlocks();
        for (int i = 0; i < blocks.length; i++) {
            MemoryBlock b = blocks[i];
            json.append("    {")
                .append("\"name\":").append(q(b.getName())).append(",")
                .append("\"start\":").append(q(b.getStart().toString())).append(",")
                .append("\"end\":").append(q(b.getEnd().toString())).append(",")
                .append("\"size\":").append(b.getSize()).append(",")
                .append("\"r\":").append(b.isRead()).append(",")
                .append("\"w\":").append(b.isWrite()).append(",")
                .append("\"x\":").append(b.isExecute()).append(",")
                .append("\"initialized\":").append(b.isInitialized())
                .append("}").append(i < blocks.length - 1 ? "," : "").append("\n");
        }
        json.append("  ],\n");

        // ── imported / external symbols (capability hints) ────────────────────
        json.append("  \"imports\": [\n");
        SymbolTable st = currentProgram.getSymbolTable();
        SymbolIterator extIt = st.getExternalSymbols();
        List<String> imports = new ArrayList<>();
        while (extIt.hasNext() && imports.size() < 4000) {
            Symbol s = extIt.next();
            if (s == null) continue;
            String nm = s.getName();
            if (nm != null && !nm.isEmpty()) imports.add(nm);
        }
        for (int i = 0; i < imports.size(); i++) {
            json.append("    ").append(q(imports.get(i)))
                .append(i < imports.size() - 1 ? "," : "").append("\n");
        }
        json.append("  ],\n");

        // ── functions: decompiled C + disassembly + syscall sites ─────────────
        json.append("  \"functions\": [\n");
        json.append("  ],\n");   // placeholder replaced below — keeps structure obvious

        // We build the functions + syscalls arrays into separate buffers, then
        // splice. (Done this way so syscall scanning shares the instruction walk.)
        StringBuilder funcs = new StringBuilder(1 << 20);
        StringBuilder syscalls = new StringBuilder();
        int funcSeen = 0;
        boolean firstFunc = true, firstSys = true;

        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (funcSeen >= maxFuncs) break;
            if (f.isExternal()) continue;
            funcSeen++;

            String fname = f.getName();
            Address fentry = f.getEntryPoint();

            // decompile to C
            String cText = "";
            try {
                DecompileResults dr = decomp.decompileFunction(f, 45, monitor);
                if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null) {
                    cText = dr.getDecompiledFunction().getC();
                    if (cText != null && cText.length() > maxDecompChars) {
                        cText = cText.substring(0, maxDecompChars) + "\n/* … truncated … */\n";
                    }
                }
            } catch (Exception ex) {
                cText = "/* decompile failed: " + ex.getMessage() + " */";
            }

            // disassembly + syscall site scan (shared instruction walk)
            StringBuilder disasm = new StringBuilder();
            int insnCount = 0;
            Instruction[] window = new Instruction[8]; // tiny ring buffer for back-scan
            int wpos = 0;
            for (Instruction insn : listing.getInstructions(f.getBody(), true)) {
                if (insnCount < maxInsnsPerFunc) {
                    disasm.append("    {")
                          .append("\"addr\":").append(q(insn.getAddress().toString())).append(",")
                          .append("\"text\":").append(q(insn.toString()))
                          .append("}").append(",").append("\n");
                }
                insnCount++;

                String mnem = insn.getMnemonicString();
                boolean isSys = "SYSCALL".equalsIgnoreCase(mnem)
                        || "SYSENTER".equalsIgnoreCase(mnem)
                        || ("INT".equalsIgnoreCase(mnem) && insn.toString().toLowerCase().contains("0x80"));
                if (isSys) {
                    long sysNum = -1;
                    // back-scan the ring buffer for a "MOV (E|R)AX, imm"
                    for (int k = 0; k < window.length; k++) {
                        Instruction prev = window[(wpos - 1 - k + window.length) % window.length];
                        if (prev == null) continue;
                        if (!"MOV".equalsIgnoreCase(prev.getMnemonicString())) continue;
                        Register r0 = prev.getRegister(0);
                        if (r0 == null) continue;
                        String rn = r0.getName().toUpperCase();
                        if (!rn.equals("EAX") && !rn.equals("RAX") && !rn.equals("AL")) continue;
                        Scalar sc = prev.getScalar(1);
                        if (sc != null) { sysNum = sc.getUnsignedValue(); break; }
                    }
                    syscalls.append(firstSys ? "" : ",\n")
                            .append("    {")
                            .append("\"addr\":").append(q(insn.getAddress().toString())).append(",")
                            .append("\"function\":").append(q(fname)).append(",")
                            .append("\"number\":").append(sysNum).append(",")
                            .append("\"insn\":").append(q(insn.toString()))
                            .append("}");
                    firstSys = false;
                }
                window[wpos] = insn;
                wpos = (wpos + 1) % window.length;
            }
            String disasmStr = disasm.toString();
            if (disasmStr.endsWith(",\n")) disasmStr = disasmStr.substring(0, disasmStr.length() - 2) + "\n";

            funcs.append(firstFunc ? "" : ",\n")
                 .append("    {")
                 .append("\"name\":").append(q(fname)).append(",")
                 .append("\"entry\":").append(q(fentry.toString())).append(",")
                 .append("\"size\":").append(f.getBody().getNumAddresses()).append(",")
                 .append("\"insn_count\":").append(insnCount).append(",")
                 .append("\"signature\":").append(q(f.getPrototypeString(false, false))).append(",")
                 .append("\"decompiled\":").append(q(cText)).append(",")
                 .append("\"disasm\":[\n").append(disasmStr).append("    ]")
                 .append("}");
            firstFunc = false;
        }

        // splice functions + syscalls into the json (replace the two placeholders)
        String head = json.toString();
        head = head.replace("  \"functions\": [\n  ],\n",
                "  \"functions\": [\n" + funcs + "\n  ],\n");
        StringBuilder out = new StringBuilder(head);
        out.append("  \"syscall_sites\": [\n").append(syscalls).append("\n  ]\n");
        out.append("}\n");

        try (FileWriter w = new FileWriter(outPath)) {
            w.write(out.toString());
        } catch (IOException ioe) {
            println("ExportAnalysis: failed to write " + outPath + ": " + ioe.getMessage());
            throw ioe;
        }
        println("ExportAnalysis: wrote " + outPath + " (" + funcSeen + " functions)");
        decomp.dispose();
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return def; }
    }
}
