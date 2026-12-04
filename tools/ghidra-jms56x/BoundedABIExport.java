// Bounded original W2 helper analysis, private output only. No global ABI inference.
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

public class BoundedABIExport extends GhidraScript {
    record Arg(String name,String space,int offset,int size){}
    record Spec(int begin,int end,String name,String convention,boolean returnsA,Arg[] args){}
    Arg r(String name,int i){return new Arg(name,"INTMEM",i,1);}
    Address addr(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    Address addr(String s,int p){return currentProgram.getAddressFactory().getAddressSpace(s).getAddress(p);}
    void need(boolean yes,String why)throws Exception{if(!yes)throw new Exception(why);}
    Parameter param(Arg a)throws Exception{
        DataType t=a.size==1?ByteDataType.dataType:WordDataType.dataType;
        VariableStorage v=a.space.equals("DPTR")?new VariableStorage(currentProgram,currentProgram.getRegister("DPTR")):
            a.space.equals("ACC")?new VariableStorage(currentProgram,currentProgram.getRegister("ACC")):
            new VariableStorage(currentProgram,addr(a.space,a.offset),a.size);
        return new ParameterImpl(a.name,t,v,currentProgram,SourceType.USER_DEFINED);
    }
    String memorySpace(PcodeOp op)throws Exception{
        need(op.getInput(0).isConstant(),"nonconstant space ID");
        AddressSpace space=currentProgram.getAddressFactory().getAddressSpace((int)op.getInput(0).getOffset());
        need(space!=null,"unknown memory space");return space.getName();
    }
    void memoryRow(StringBuilder table,int entry,int pc,PcodeOp op,String stage)throws Exception{
        if(op.getOpcode()!=PcodeOp.LOAD&&op.getOpcode()!=PcodeOp.STORE)return;
        Varnode pointer=op.getInput(1);int width=op.getOpcode()==PcodeOp.LOAD?op.getOutput().getSize():op.getInput(2).getSize();
        table.append(String.format("%04X\t%04X\t%s\t%s\t%s\t%d\t%s\n",entry,pc,stage,op.getMnemonic(),memorySpace(op),width,pointer.isConstant()?Long.toHexString(pointer.getOffset()):"dynamic"));
    }
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-b0-analysis"),"bounded bank0 profile required");
        byte[] code=new byte[0xdf65];
        need(currentProgram.getMemory().getBytes(addr(0),code)==code.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals("2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"),"baseline mismatch");
        Spec[] specs={
          new Spec(0x59f7,0x5a10,"jm_typed_read_b0","__jm_read_b0",true,new Arg[]{r("mem_type",3),r("addr_hi",2),r("addr_lo",1)}),
          new Spec(0x5a10,0x5a32,"jm_typed_write_b0","__jm_write_b0",false,new Arg[]{r("mem_type",3),r("base_hi",2),r("base_lo",1),new Arg("offset","DPTR",0,2),new Arg("value","ACC",0,1)}),
          new Spec(0xab00,0xab1c,"jm_copy_xdata_b0","__jm_copy_b0",false,new Arg[]{r("length_code",3),r("dst_hi",4),r("dst_lo",5),r("src_hi",6),r("src_lo",7)}),
          new Spec(0xab1c,0xab39,"jm_copy_code_b0","__jm_copy_b0",false,new Arg[]{r("length_code",3),r("dst_hi",4),r("dst_lo",5),r("src_hi",6),r("src_lo",7)})
        };
        Path out=Path.of(getScriptArgs()[0]);Files.createDirectory(out);
        StringBuilder graph=new StringBuilder("function\tfrom\tto\tkind\n");
        StringBuilder mem=new StringBuilder("function\tpc\tstage\top\tspace\twidth\taddress\n");
        StringBuilder storage=new StringBuilder("function\tparameter\tstorage\n");
        StringBuilder manifest=new StringBuilder("entry\tname\tconvention\tparams\tbytes\tinstructions\tedges\tc_chars\n");
        int total=0,edges=0,params=0;
        DecompInterface dec=new DecompInterface();
        try{
            need(dec.openProgram(currentProgram),"decompiler open: "+dec.getLastMessage());
            for(Spec s:specs){
                AddressSet range=new AddressSet(addr(s.begin),addr(s.end-1));
                need(getFunctionAt(addr(s.begin))==null,"not fresh program");
                DisassembleCommand cmd=new DisassembleCommand(addr(s.begin),range,true);
                need(cmd.applyTo(currentProgram,monitor),"disassembly failed "+s.name);
                int local=0,localEdges=0,covered=0;
                for(int p=s.begin;p<s.end;){
                    Instruction i=getInstructionAt(addr(p));
                    need(i!=null&&p+i.getLength()<=s.end,"instruction gap or extent");
                    need(!i.getFlowType().isCall()&&!i.getFlowType().isComputed(),"unbounded transfer");
                    for(Address target:i.getFlows()){
                        need(range.contains(target)&&getInstructionAt(target)!=null,"out-of-body target");
                        graph.append(String.format("%04X\t%04X\t%04X\tbranch\n",s.begin,p,target.getOffset()));localEdges++;
                    }
                    Address next=i.getFallThrough();
                    if(next!=null){
                        need(range.contains(next)&&getInstructionAt(next)!=null,"out-of-body fallthrough");
                        graph.append(String.format("%04X\t%04X\t%04X\tfallthrough\n",s.begin,p,next.getOffset()));localEdges++;
                    }else if(i.getFlowType().isTerminal()){
                        graph.append(String.format("%04X\t%04X\t-\treturn\n",s.begin,p));localEdges++;
                    }
                    // Bound profile requires no writes to PSW bank bits. Exact original
                    // hash plus reviewed four bodies; reject any direct PSW operand.
                    need(!i.toString().contains("PSW"),"PSW operand outside bounded bank0 contract");
                    for(PcodeOp op:i.getPcode())memoryRow(mem,s.begin,p,op,"raw");
                    p+=i.getLength();covered+=i.getLength();local++;
                }
                need(covered==s.end-s.begin,"body coverage");
                Function f=currentProgram.getFunctionManager().createFunction(s.name,addr(s.begin),range,SourceType.USER_DEFINED);
                need(f!=null,"function create");
                List<Parameter> args=new ArrayList<>();for(Arg a:s.args)args.add(param(a));
                ReturnParameterImpl ret=s.returnsA?
                    new ReturnParameterImpl(ByteDataType.dataType,currentProgram.getRegister("ACC"),currentProgram):
                    new ReturnParameterImpl(VoidDataType.dataType,currentProgram);
                need(currentProgram.getCompilerSpec().getCallingConvention(s.convention)!=null,"compiler model missing");
                f.updateFunction(s.convention,ret,args,Function.FunctionUpdateType.CUSTOM_STORAGE,true,SourceType.USER_DEFINED);
                f.setComment("W01 Phase15 ABI contract, W07 bounded bank0 analysis; selector0 entry hypothesis; no universal calling convention or physical mapping. Void denotes no declared semantic result, not no register clobber.");
                need(f.hasCustomVariableStorage()&&f.getParameterCount()==args.size(),"signature storage");
                for(int i=0;i<args.size();i++){
                    need(f.getParameter(i).getVariableStorage().equals(args.get(i).getVariableStorage()),"argument storage");
                    storage.append(String.format("%04X\t%s\t%s\n",s.begin,f.getParameter(i).getName(),f.getParameter(i).getVariableStorage()));
                }
                dec.flushCache();
                DecompileResults d=dec.decompileFunction(f,60,monitor);
                need(d.decompileCompleted()&&d.getDecompiledFunction()!=null,"decompile "+s.name+": "+d.getErrorMessage());
                need(d.getHighFunction()!=null&&d.getHighFunction().getFunctionPrototype().getNumParams()==args.size(),"high prototype parameter count");
                var ops=d.getHighFunction().getPcodeOps();while(ops.hasNext()){
                    PcodeOp op=ops.next();memoryRow(mem,s.begin,(int)op.getSeqnum().getTarget().getOffset(),op,"high");
                }
                String c="/* ANALYSIS ONLY: bank0 entry assumed. Read memory.tsv for CODE/EXTMEM/INTMEM distinctions; C is not compilable firmware. */\n"+d.getDecompiledFunction().getC();
                need(c.contains(s.name),"name absent from C");
                for(Arg a:s.args)need(c.contains(a.name),"argument absent from C: "+a.name);
                Files.writeString(out.resolve(s.name+".c"),c);
                manifest.append(String.format("%04X\t%s\t%s\t%d\t%d\t%d\t%d\t%d\n",s.begin,s.name,s.convention,args.size(),covered,local,localEdges,c.length()));
                total+=local;edges+=localEdges;params+=args.size();
            }
        }finally{dec.dispose();}
        Files.writeString(out.resolve("cfg.tsv"),graph.toString());
        Files.writeString(out.resolve("functions.tsv"),manifest.toString());
        Files.writeString(out.resolve("memory.tsv"),mem.toString());
        Files.writeString(out.resolve("storage.tsv"),storage.toString());
        println("BOUNDED_ABI_EXPORT_PASS functions=4 params="+params+" instructions="+total+" edges="+edges);
    }
}
