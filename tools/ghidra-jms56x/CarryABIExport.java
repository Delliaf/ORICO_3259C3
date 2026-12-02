// Compare default and explicitly PSW-backed return storage for two verified
// original helpers. This is a local analysis override, not a universal ABI.
// Carry is bit 7 of the returned PSW byte, not an independent byte register.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.pcode.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
public class CarryABIExport extends GhidraScript {
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Function make(int entry,String name,String spans)throws Exception{
        AddressSet body=new AddressSet();Set<Integer> starts=new HashSet<>();
        for(String pair:spans.split(",")){
            String[] v=pair.split(":");int pc=Integer.parseInt(v[0]),n=Integer.parseInt(v[1]);
            need(n>=1&&n<=3&&starts.add(pc),"span");
            Instruction i=getInstructionAt(a(pc));
            if(i==null){
                need(new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+n-1)),false).applyTo(currentProgram,monitor),"decode");
                i=getInstructionAt(a(pc));
            }
            need(i!=null&&i.getLength()==n&&i.getFlowOverride()==FlowOverride.NONE&&!i.getFlowType().isComputed(),"instruction mismatch");
            body.addRange(a(pc),a(pc+n-1));
        }
        for(int pc:starts){
            Instruction i=getInstructionAt(a(pc));Address ft=i.getFallThrough();
            if(ft!=null)need(starts.contains((int)ft.getOffset()),"fall outside");
            if(!i.getFlowType().isCall())for(Address t:i.getFlows())need(starts.contains((int)t.getOffset()),"branch outside");
        }
        need(starts.contains(entry),"entry");
        Function f=currentProgram.getFunctionManager().createFunction(name,a(entry),body,SourceType.USER_DEFINED);
        need(f!=null,"create "+name);return f;
    }
    boolean depends(Varnode v,PcodeOp source,Set<PcodeOp> seen,int budget){
        if(v==null||budget==0)return false;PcodeOp d=v.getDef();
        if(d==null)return false;if(d==source)return true;
        if(!seen.add(d))return false;
        for(Varnode x:d.getInputs())if(depends(x,source,seen,budget-1))return true;
        return false;
    }
    void export(DecompInterface dec,Function f,Path out,String stage,StringBuilder audit)throws Exception{
        dec.flushCache();
        DecompileResults d=dec.decompileFunction(f,90,monitor);
        need(d.decompileCompleted()&&d.getDecompiledFunction()!=null&&d.getHighFunction()!=null,"decompile "+f.getName()+": "+d.getErrorMessage());
        Files.writeString(out.resolve(stage+"_"+f.getName()+".c"),"/* ANALYSIS ONLY. Bounded PSW return is not a universal calling convention. See audit.tsv. */\n"+d.getDecompiledFunction().getC());
        ArrayList<PcodeOpAST> ops=new ArrayList<>();var it=d.getHighFunction().getPcodeOps();while(it.hasNext())ops.add(it.next());
        for(PcodeOpAST op:ops){
            if(op.getOpcode()!=PcodeOp.CALL||op.getInput(0)==null)continue;
            long target=op.getInput(0).getOffset();if(target!=0xca3c&&target!=0xcaa2)continue;
            Varnode value=op.getOutput();
            int consumers=0;
            for(PcodeOpAST branch:ops)if(branch.getOpcode()==PcodeOp.CBRANCH&&depends(branch.getInput(1),op,new HashSet<>(),128))consumers++;
            audit.append(String.format("%s\t%s\t%04X\t%04X\t%s\t%d\n",stage,f.getName(),op.getSeqnum().getTarget().getOffset(),target,value==null?"none":value.getAddress().toString()+":"+value.getSize(),consumers));
        }
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"dynamic ALU profile");
        String[] args=getScriptArgs();need(args.length==3,"plan hash output");
        Path plan=Path.of(args[0]),out=Path.of(args[2]);need(sha(Files.readAllBytes(plan)).equals(args[1]),"plan identity");
        byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a(0),code)==code.length,"CODE read");
        need(sha(code).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline");
        List<String> rows=Files.readAllLines(plan);need((rows.size()==4||rows.size()==5)&&rows.get(0).equals("H\t"+sha(code)),"plan header");
        Map<Integer,Function> fs=new TreeMap<>();
        for(String row:rows.subList(1,rows.size())){
            String[] r=row.split("\t");int pc=Integer.parseInt(r[1]);need(r.length==4&&r[0].equals("F")&&Set.of(0x4225,0xca3c,0xcaa2,0x2b8d).contains(pc),"plan function");
            need(fs.put(pc,make(pc,r[2],r[3]))==null,"duplicate");
        }
        need(fs.keySet().containsAll(Set.of(0x4225,0xca3c,0xcaa2)),"required bodies");
        Files.createDirectory(out);StringBuilder audit=new StringBuilder("stage\tfunction\tcall_pc\ttarget\toutput\tdependent_branches\n");
        DecompInterface dec=new DecompInterface();try{
            need(dec.openProgram(currentProgram),"decompiler");
            for(Function f:fs.values())export(dec,f,out,"default",audit);
            for(int t:new int[]{0xca3c,0xcaa2}){
                Function f=fs.get(t);
                ReturnParameterImpl ret=new ReturnParameterImpl(ByteDataType.dataType,currentProgram.getRegister("PSW"),currentProgram);
                f.updateFunction("__stdcall",ret,new ArrayList<Parameter>(),Function.FunctionUpdateType.CUSTOM_STORAGE,true,SourceType.USER_DEFINED);
                need(f.hasCustomVariableStorage()&&f.getParameterCount()==0&&f.getReturn().getVariableStorage().equals(ret.getVariableStorage()),"PSW return storage");
                f.setComment("Verified local carry predicate: PSW bit7 is 1 iff all four XDATA bytes are zero. Byte storage is PSW, NOT a bool/ACC return. DPS/bank and frame model conditions apply. Other flag bits are not result.");
            }
            for(Function f:fs.values())export(dec,f,out,"psw",audit);
        }finally{dec.dispose();}
        Files.writeString(out.resolve("audit.tsv"),audit.toString());
        byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after),"CODE changed");
        println("CARRY_ABI_EXPORT_PASS functions="+fs.size()+" overrides=2 variants="+(2*fs.size())+" code_unchanged=true");
    }
}
