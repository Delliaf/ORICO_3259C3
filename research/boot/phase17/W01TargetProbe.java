// Synthetic target fixture only: inspect SDCC-generated function, not vendor ROM.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.*;
public class W01TargetProbe extends GhidraScript {
    public void run() throws Exception {
        var entry=currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseLong(getScriptArgs()[0],16));
        disassemble(entry);
        Function f=getFunctionAt(entry);
        if(f==null) f=createFunction(entry,"jm_w2_status_code");
        if(f==null) throw new Exception("missing function");
        int count=0;
        var it=currentProgram.getListing().getInstructions(f.getBody(),true);
        while(it.hasNext()){var i=it.next();count++;println("W01_INSN "+i.getAddress()+" "+i);}
        if(count<10) throw new Exception("unexpected function body");
        var dc=new DecompInterface();
        try {
            if(!dc.openProgram(currentProgram))throw new Exception("decompiler open failed");
            var result=dc.decompileFunction(f,30,monitor);
            if(!result.decompileCompleted())throw new Exception(result.getErrorMessage());
            println("W01_DECOMPILE\n"+result.getDecompiledFunction().getC());
            println("W01_GHIDRA_PASS instructions="+count);
        } finally { dc.dispose(); }
    }
}
