// Apply the two previously qualified dynamic Carry return declarations
// to a separate private, persistent original analysis project.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import java.util.*;
import java.nio.file.*;
import java.security.*;

public class ClassifiedCarryABI extends GhidraScript {
    static final String CODE="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54";
    static final String PLAN="03cc186714d914af774cca112be97227bf72d895a4d742ffbd09bfb8d2c028be";
    static final Set<Integer> TARGETS=Set.of(0xca3c,0xcaa2);
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    boolean depends(Varnode v,PcodeOp source,Set<PcodeOp> seen,int budget){
        if(v==null||budget==0)return false;PcodeOp d=v.getDef();
        if(d==null)return false;if(d==source)return true;if(!seen.add(d))return false;
        for(Varnode x:d.getInputs())if(depends(x,source,seen,budget-1))return true;
        return false;
    }
    public void run()throws Exception{
        need(isRunningHeadless(),"headless only");
        String[] args=getScriptArgs();need(args.length==3&&(args[0].equals("apply")||args[0].equals("check")),"apply/check plan output");
        boolean apply=args[0].equals("apply");Path plan=Path.of(args[1]),out=Path.of(args[2]);
        need(sha(Files.readAllBytes(plan)).equals(PLAN),"exact plan");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"),"profile");
        byte[] code=new byte[0xdf65];need(currentProgram.getMemory().getBytes(a(0),code)==code.length&&sha(code).equals(CODE),"exact CODE");
        need(currentProgram.getFunctionManager().getFunctionCount()==322,"primary function inventory");
        Map<Integer,Set<Integer>> bodies=new TreeMap<>();Map<Integer,Integer> spans=new TreeMap<>();
        for(String l:Files.readAllLines(plan).subList(1,Files.readAllLines(plan).size())){
            String[] f=l.split("\\t");int pc=Integer.parseInt(f[1]);
            if(f[0].equals("I"))spans.put(pc,Integer.parseInt(f[2]));
            else if(f[0].equals("F")){Set<Integer>b=new TreeSet<>();for(String p:f[2].split(","))b.add(Integer.parseInt(p));bodies.put(pc,b);}
            else throw new Exception("plan row");
        }
        Map<Integer,Map<Integer,Integer>> callers=new TreeMap<>();
        for(var e:bodies.entrySet())for(int pc:e.getValue()){
            Instruction i=getInstructionAt(a(pc));need(i!=null&&i.getLength()==spans.get(pc)&&i.getFlowOverride()==FlowOverride.NONE,"instruction identity");
            if(!i.getFlowType().isCall())continue;
            for(Address t:i.getFlows())if(TARGETS.contains((int)t.getOffset())){
                need(spans.get(pc)==3&&(code[pc]&255)==0x12&&(code[pc+3]&255)==0x40,"qualified direct JC consumer");
                callers.computeIfAbsent(e.getKey(),k->new TreeMap<>()).put(pc,(int)t.getOffset());
            }
        }
        need(callers.size()==2&&callers.values().stream().mapToInt(Map::size).sum()==5,"caller inventory");
        Set<Integer> touched=new TreeSet<>(TARGETS);touched.addAll(callers.keySet());
        Map<Integer,Function> fs=new TreeMap<>();
        for(int p:touched){
            Function f=currentProgram.getFunctionManager().getFunctionAt(a(p));need(f!=null,"primary entry");
            AddressSet b=new AddressSet();for(int q:bodies.get(p))b.addRange(a(q),a(q+spans.get(q)-1));
            need(f.getBody().hasSameAddresses(b),"exact primary body");fs.put(p,f);
        }
        var storage=new VariableStorage(currentProgram,currentProgram.getRegister("PSW"));
        for(int p:TARGETS){Function f=fs.get(p);need(apply?!f.hasCustomVariableStorage():(f.hasCustomVariableStorage()&&f.getParameterCount()==0&&f.getReturn().getVariableStorage().equals(storage)),"expected ABI state");}
        Files.createDirectory(out);
        end(true);need(currentProgram.getCurrentTransactionInfo()==null,"outer transaction remains");
        int tx=currentProgram.startTransaction("W07 qualified Carry storage");boolean commit=false;
        try{
            if(apply)for(int p:TARGETS){
                Function f=fs.get(p);
                ReturnParameterImpl ret=new ReturnParameterImpl(ByteDataType.dataType,currentProgram.getRegister("PSW"),currentProgram);
                f.updateFunction("__stdcall",ret,new ArrayList<Parameter>(),Function.FunctionUpdateType.CUSTOM_STORAGE,true,SourceType.USER_DEFINED);
                need(f.hasCustomVariableStorage()&&f.getParameterCount()==0&&f.getReturn().getVariableStorage().equals(storage),"return storage");
                String old=f.getComment();
                f.setComment((old==null||old.isEmpty()?"":old+"\n")+"W07 bounded Carry ABI: PSW byte storage; only bit7 is semantic zero predicate. Implicit bank, DPS and memory; no universal ABI.");
            }
            int matched=0,dependent=0;
            DecompInterface dec=new DecompInterface();
            try{
                need(dec.openProgram(currentProgram),"decompiler");
                for(var entry:callers.entrySet()){
                    monitor.checkCancelled();Function f=fs.get(entry.getKey());
                    DecompileResults d=dec.decompileFunction(f,90,monitor);
                    need(d.decompileCompleted()&&d.getDecompiledFunction()!=null&&d.getHighFunction()!=null,"caller decompile");
                    List<PcodeOpAST> ops=new ArrayList<>();var it=d.getHighFunction().getPcodeOps();while(it.hasNext())ops.add(it.next());
                    Set<Integer> found=new TreeSet<>();
                    for(PcodeOpAST op:ops){
                        if(op.getOpcode()!=PcodeOp.CALL)continue;
                        int pc=(int)op.getSeqnum().getTarget().getOffset();Integer t=entry.getValue().get(pc);if(t==null)continue;
                        need(op.getInput(0).getOffset()==t&&found.add(pc),"CALL identity");
                        Varnode value=op.getOutput();need(value!=null&&value.getSize()==1&&value.getAddress().equals(currentProgram.getRegister("PSW").getAddress()),"PSW return value");
                        long n=ops.stream().filter(b->b.getOpcode()==PcodeOp.CBRANCH&&depends(b.getInput(1),op,new HashSet<>(),128)).count();
                        need(n>=1,"missing returned flag branch dependency");matched++;dependent+=n;
                    }
                    need(found.equals(entry.getValue().keySet()),"all qualified sites preserved");
                    Files.writeString(out.resolve(String.format("%04X.c",entry.getKey())),d.getDecompiledFunction().getC());
                }
            }finally{dec.dispose();}
            need(matched==5,"coverage");
            byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after)&&currentProgram.getFunctionManager().getFunctionCount()==322,"CODE or function inventory changed");
            monitor.checkCancelled();commit=apply;
            println("CLASSIFIED_CARRY_ABI_PASS mode="+args[0]+" overrides=2 caller_regions=2 calls="+matched+" dependent_branches="+dependent+" code_unchanged=true");
        }finally{currentProgram.endTransaction(tx,commit);}
        need(currentProgram.getCurrentTransactionInfo()==null,"transaction remains");
    }
}
