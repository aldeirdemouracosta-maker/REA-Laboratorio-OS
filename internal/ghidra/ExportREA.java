// REA Core export script: dumps program metadata, functions, imports and
// strings as JSON. Run by analyzeHeadless; it never modifies the program.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.Iterator;

public class ExportREA extends GhidraScript {
    private static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        int maxFn = 5000, maxStr = 500;
        try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
            Program p = currentProgram;
            w.print("{\"program\":" + q(p.getName()));
            w.print(",\"language\":" + q(p.getLanguageID().toString()));
            w.print(",\"compiler\":" + q(p.getCompilerSpec().getCompilerSpecID().toString()));
            w.print(",\"format\":" + q(p.getExecutableFormat()));
            w.print(",\"image_base\":" + q(p.getImageBase().toString()));
            w.print(",\"function_count\":" + p.getFunctionManager().getFunctionCount());

            w.print(",\"functions\":[");
            int n = 0;
            for (Function f : p.getFunctionManager().getFunctions(true)) {
                if (n >= maxFn) break;
                if (n++ > 0) w.print(",");
                w.print("{\"name\":" + q(f.getName()) + ",\"entry\":" + q(f.getEntryPoint().toString())
                    + ",\"size\":" + f.getBody().getNumAddresses() + ",\"thunk\":" + f.isThunk() + "}");
            }
            w.print("],\"imports\":[");
            n = 0;
            SymbolIterator ext = p.getSymbolTable().getExternalSymbols();
            while (ext.hasNext()) {
                Symbol s = ext.next();
                if (n++ > 0) w.print(",");
                w.print(q(s.getParentNamespace().getName() + "::" + s.getName()));
            }
            w.print("],\"strings\":[");
            n = 0;
            Iterator<Data> it = p.getListing().getDefinedData(true).iterator();
            while (it.hasNext() && n < maxStr) {
                Data d = it.next();
                if (!d.hasStringValue()) continue;
                if (n++ > 0) w.print(",");
                w.print("{\"addr\":" + q(d.getAddress().toString()) + ",\"value\":" + q(String.valueOf(d.getValue())) + "}");
            }
            w.print("]}");
        }
    }
}
