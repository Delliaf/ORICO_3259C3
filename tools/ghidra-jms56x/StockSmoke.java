// Stock 8051 isolation regression.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.*;
public class StockSmoke extends GhidraScript {
 public void run() throws Exception {
   if(!currentProgram.getLanguageID().toString().equals("8051:BE:16:default"))
     throw new Exception("wrong language");
   var a=currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0);
   disassemble(a);
   Function f=getFunctionAt(a);
   if(f==null) f=createFunction(a,"stock_smoke");
   if(f==null) throw new Exception("no function");
   DecompInterface dc=new DecompInterface();
   try {
     if(!dc.openProgram(currentProgram)) throw new Exception("openProgram failed");
     var r=dc.decompileFunction(f,30,monitor);
     if(!r.decompileCompleted() || !r.getDecompiledFunction().getC().contains("uEXTMEM1234 = 0x2a"))
       throw new Exception("stock decompilation incorrect");
     println("STOCK_8051_PASS");
   } finally { dc.dispose(); }
 }
}
