// Apply explicitly scoped, hash-bound ABI declarations. No inferred universal ABI.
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
public class PracticalABIExport extends GhidraScript {
    static final String SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54";
    static final Set<Integer> B0=Set.of(0x59f7,0x5a10,0xab00,0xab1c,0xc685), DYNAMIC=Set.of(0xca3c,0xcaa2);
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    VariableStorage storage(String name,boolean bank0)throws Exception{
        if(name.matches("R[0-7]")){
            need(bank0,"fixed Rn storage requires bank0 analysis");
            return new VariableStorage(currentProgram,currentProgram.getAddressFactory().getAddressSpace("INTMEM").getAddress(name.charAt(1)-'0'),1);
        }
        need(Set.of("ACC","DPTR","PSW").contains(name),"unsupported location");
        return new VariableStorage(currentProgram,currentProgram.getRegister(name));
    }
    DataType type(String s){return s.equals("DPTR")?WordDataType.dataType:ByteDataType.dataType;}
    public void run()throws Exception{
        String[] args=getScriptArgs();need(args.length==3,"plan expected hash new output");
        Path plan=Path.of(args[0]),out=Path.of(args[2]);need(sha(Files.readAllBytes(plan)).equals(args[1]),"plan identity");
        List<String> rows=Files.readAllLines(plan);String[] h=rows.get(0).split("\t");
        need(h.length==3&&h[0].equals("H")&&h[1].equals(SHA),"header");
        boolean bank0=h[2].equals("b0");
        need(bank0||h[2].equals("dynamic"),"profile");
        need(args[1].equals(bank0?"daf184db5cddcd8d2681da5cd2f2c76fd057dbc36c52688b4f34d0db5e207a44":"c4d117be47c909da0524b29de61fee8108c2b4d19887d2b35800465915f67c9b"),"unqualified ABI plan; review required");
        String expected=bank0?"8051:BE:16:JMS56x-W2-b0-analysis":"8051:BE:16:JMS56x-W2-alu-experimental";
        need(currentProgram.getLanguageID().toString().equals(expected),"profile mismatch");
        Set<Integer> allowed=bank0?B0:DYNAMIC,seen=new HashSet<>();
        need(rows.size()==allowed.size()+1&&currentProgram.getFunctionManager().getFunctionCount()==0,"fresh project and complete plan");
        byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a(0),code)==code.length&&sha(code).equals(SHA),"CODE identity");
        Files.createDirectory(out);
        StringBuilder manifest=new StringBuilder("entry\tname\tprofile\tconvention\tparams\treturn_storage\thigh_return_values\tinstructions\n");
        StringBuilder mem=new StringBuilder("entry\tpc\tstage\top\tspace\twidth\n");
        StringBuilder signatures=new StringBuilder("entry\targument\tstorage\n");
        DecompInterface dec=new DecompInterface();
        try{
            need(dec.openProgram(currentProgram),"decompiler open");
            for(String row:rows.subList(1,rows.size())){
                String[] r=row.split("\t");need(r.length==9&&r[0].equals("F"),"row");
                int entry=Integer.parseInt(r[1]);need(allowed.contains(entry)&&seen.add(entry),"entry scope");
                need(r[2].matches("jm_[a-z0-9_]+")&&!r[7].isBlank()&&!r[8].isBlank(),"provenance");
                AddressSet body=new AddressSet();Set<Integer> starts=new HashSet<>();
                for(String pair:r[6].split(",")){
                    String[] v=pair.split(":");int pc=Integer.parseInt(v[0]),n=Integer.parseInt(v[1]);
                    need(n>=1&&n<=3&&starts.add(pc)&&!body.intersects(new AddressSet(a(pc),a(pc+n-1))),"span");
                    Instruction i=getInstructionAt(a(pc));
                    if(i==null){need(new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+n-1)),false).applyTo(currentProgram,monitor),"decode");i=getInstructionAt(a(pc));}
                    need(i!=null&&i.getLength()==n&&i.getFlowOverride()==FlowOverride.NONE&&!i.getFlowType().isCall()&&!i.getFlowType().isComputed(),"body shape");
                    if(bank0)need(!i.toString().contains("PSW"),"explicit PSW access in fixed-bank body");
                    body.addRange(a(pc),a(pc+n-1));
                    for(PcodeOp op:i.getPcode())memory(mem,entry,pc,"raw",op);
                }
                need(starts.contains(entry),"entry body");
                for(int pc:starts){
                    Instruction i=getInstructionAt(a(pc));
                    for(Address t:i.getFlows())need(starts.contains((int)t.getOffset()),"branch outside body");
                    Address ft=i.getFallThrough();if(ft!=null)need(starts.contains((int)ft.getOffset()),"fall outside body");
                    else if(i.getFlows().length==0)need((code[pc]&255)==0x22,"ordinary return required");
                }
                Function f=currentProgram.getFunctionManager().createFunction(r[2],a(entry),body,SourceType.USER_DEFINED);
                need(f!=null,"create");
                List<Parameter> params=new ArrayList<>();
                if(!r[5].equals("-"))for(String arg:r[5].split(",")){
                    String[] x=arg.split(":");need(x.length==2&&x[0].matches("[a-z_]+"),"arg");
                    params.add(new ParameterImpl(x[0],type(x[1]),storage(x[1],bank0),currentProgram,SourceType.USER_DEFINED));
                }
                ReturnParameterImpl ret=r[4].equals("void")?new ReturnParameterImpl(VoidDataType.dataType,currentProgram):
                    new ReturnParameterImpl(type(r[4]),storage(r[4],bank0),currentProgram);
                need(currentProgram.getCompilerSpec().getCallingConvention(r[3])!=null,"convention");
                f.updateFunction(r[3],ret,params,Function.FunctionUpdateType.CUSTOM_STORAGE,true,SourceType.USER_DEFINED);
                need(f.hasCustomVariableStorage()&&f.getParameterCount()==params.size()&&f.getReturn().getVariableStorage().equals(ret.getVariableStorage()),"signature storage");
                for(int i=0;i<params.size();i++){
                    need(f.getParameter(i).getVariableStorage().equals(params.get(i).getVariableStorage()),"param storage");
                    signatures.append(String.format("%04X\t%s\t%s\n",entry,f.getParameter(i).getName(),f.getParameter(i).getVariableStorage()));
                }
                f.setComment("W07 bounded ABI ONLY: "+r[7]+"; evidence "+r[8]+". Other clobbers and physical mapping unverified. Void means no declared semantic result.");
                dec.flushCache();
                DecompileResults d=dec.decompileFunction(f,90,monitor);
                need(d.decompileCompleted()&&d.getDecompiledFunction()!=null&&d.getHighFunction()!=null,"decompile "+r[2]);
                need(d.getHighFunction().getFunctionPrototype().getNumParams()==params.size(),"high params");
                int highReturns=0;var it=d.getHighFunction().getPcodeOps();while(it.hasNext()){
                    PcodeOp op=it.next();memory(mem,entry,(int)op.getSeqnum().getTarget().getOffset(),"high",op);
                    if(op.getOpcode()==PcodeOp.RETURN&&op.getNumInputs()>1)highReturns++;
                }
                need((highReturns>0)!=r[4].equals("void"),"high return presence");
                String c="/* ANALYSIS ONLY. "+r[7]+". Read memory.tsv for distinct address spaces. Not compilable firmware. */\n"+d.getDecompiledFunction().getC();
                need(c.contains(r[2]),"C name");
                Files.writeString(out.resolve(r[2]+".c"),c);
                manifest.append(String.format("%04X\t%s\t%s\t%s\t%d\t%s\t%d\t%d\n",entry,r[2],h[2],r[3],params.size(),f.getReturn().getVariableStorage(),highReturns,starts.size()));
            }
        }finally{dec.dispose();}
        need(seen.equals(allowed),"missing entries");
        byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after),"CODE changed");
        Files.writeString(out.resolve("functions.tsv"),manifest.toString());
        Files.writeString(out.resolve("storage.tsv"),signatures.toString());
        Files.writeString(out.resolve("memory.tsv"),mem.toString());
        println("PRACTICAL_ABI_EXPORT_PASS profile="+h[2]+" entries="+seen.size()+" code_unchanged=true");
    }
    void memory(StringBuilder m,int entry,int pc,String stage,PcodeOp op)throws Exception{
        if(op.getOpcode()!=PcodeOp.LOAD&&op.getOpcode()!=PcodeOp.STORE)return;
        need(op.getInput(0).isConstant(),"memory space ID");
        AddressSpace space=currentProgram.getAddressFactory().getAddressSpace((int)op.getInput(0).getOffset());need(space!=null,"memory space");
        int width=op.getOpcode()==PcodeOp.LOAD?op.getOutput().getSize():op.getInput(2).getSize();
        m.append(String.format("%04X\t%04X\t%s\t%s\t%s\t%d\n",entry,pc,stage,op.getMnemonic(),space.getName(),width));
    }
}
