// Context-scoped analysis of cross-engine constant return consumers.
// Do not install these candidate declarations globally or infer input ABI.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class ConstantReturnContext extends GhidraScript {
    static final Map<String,String> PLAN=Map.of("w1b0","880c3e2045443c8d94537a5c66b1f83a0c5c0d26d08272470709f1af696e6a77","w2","03cc186714d914af774cca112be97227bf72d895a4d742ffbd09bfb8d2c028be");
    static final Map<String,String> SITE=Map.of("w1b0","96505d92e969d9c1218117d9471873aa9354157773c01d636dcfe40d4295c8cb","w2","0878c294c375f6dadca2a1c470eeb7dffbcbf46f7a9a3af7eadcdbe4c14410ea");
    static final Map<String,String> NATIVE=Map.of("w1b0","e29fad6be1b93691e454605c832b85cd53965495f0475fdb4a37ab202f26616f","w2","4ca425f6b6141594feb2291e63a72a37efac0258265e294b2bea46d9f00b079a");
    record Site(int target,int ret,String reg){}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    boolean depends(Varnode v,PcodeOp source,Set<PcodeOp> seen,int budget){
        if(v==null||budget==0)return false;PcodeOp d=v.getDef();
        if(d==null)return false;if(d==source)return true;if(!seen.add(d))return false;
        for(Varnode x:d.getInputs())if(depends(x,source,seen,budget-1))return true;
        return false;
    }
    void export(Function f,Map<Integer,Site> selected,Map<Integer,Integer> internal,Path out,BufferedWriter w,String stage)throws Exception{
        DecompInterface dec=new DecompInterface();
        try{
            need(dec.openProgram(currentProgram),"decompiler");
            DecompileResults d=dec.decompileFunction(f,90,monitor);
            need(d.decompileCompleted()&&d.getDecompiledFunction()!=null&&d.getHighFunction()!=null,"decompile");
            String c=d.getDecompiledFunction().getC();Files.writeString(out.resolve(stage+"_"+String.format("%04X",f.getEntryPoint().getOffset())+".c"),c);
            List<PcodeOpAST> ops=new ArrayList<>();var it=d.getHighFunction().getPcodeOps();while(it.hasNext())ops.add(it.next());
            Set<Integer> matched=new TreeSet<>();
            for(PcodeOpAST op:ops){
                if(op.getOpcode()!=PcodeOp.CALL)continue;int pc=(int)op.getSeqnum().getTarget().getOffset();
                if(internal.containsKey(pc)){need(op.getInput(0).getOffset()==internal.get(pc)&&matched.add(pc),"internal CALL identity");}
                Site s=selected.get(pc);if(s==null)continue;need(op.getInput(0).getOffset()==s.target(),"selected CALL target");
                Varnode value=op.getOutput();
                boolean storage=value!=null&&value.getSize()==1&&value.getAddress().equals(currentProgram.getRegister(s.reg()).getAddress());
                int direct=0,all=0;
                for(PcodeOpAST use:ops){
                    boolean wanted=s.reg().equals("PSW")?use.getOpcode()==PcodeOp.CBRANCH:(use.getOpcode()==PcodeOp.STORE||use.getOpcode()==PcodeOp.COPY);
                    if(!wanted||!Arrays.stream(use.getInputs()).anyMatch(x->depends(x,op,new HashSet<>(),128)))continue;
                    all++;if(use.getSeqnum().getTarget().getOffset()==s.ret())direct++;
                }
                w.write(stage+"\t"+f.getEntryPoint().getOffset()+"\t"+pc+"\t"+(storage?1:0)+"\t"+direct+"\t"+all+"\t"+internal.size()+"\n");
            }
            need(matched.equals(internal.keySet()),"internal CALL loss");
        }finally{dec.dispose();}
    }
    public void run()throws Exception{
        need(isRunningHeadless(),"headless only");
        String[] args=getScriptArgs();need(args.length==4,"original plan, sites, native result, output");
        Path plan=Path.of(args[0]),site=Path.of(args[1]),nativeRows=Path.of(args[2]),out=Path.of(args[3]);
        List<String> rows=Files.readAllLines(plan);String[] h=rows.get(0).split("\\t");String v=h[1];boolean w2=v.equals("w2");
        need(h.length==5&&h[4].equals("original")&&PLAN.containsKey(v)&&sha(Files.readAllBytes(plan)).equals(PLAN.get(v))&&sha(Files.readAllBytes(site)).equals(SITE.get(v))&&sha(Files.readAllBytes(nativeRows)).equals(NATIVE.get(v)),"exact input pins");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-"+(w2?"W2":"W1")+"-alu-experimental"),"profile");
        byte[] code=new byte[Integer.parseInt(h[2])];need(currentProgram.getMemory().getBytes(a(0),code)==code.length&&sha(code).equals(h[3]),"CODE");
        need(currentProgram.getFunctionManager().getFunctionCount()==0,"fresh project");
        Map<Integer,Integer> pass=new TreeMap<>();
        List<String> nr=Files.readAllLines(nativeRows);
        for(String l:nr.subList(1,nr.size())){String[] f=l.split("\\t");if(f[5].equals("pass"))pass.merge(Integer.parseInt(f[0]),1,Integer::sum);}
        Map<Integer,Site> good=new TreeMap<>();
        List<String> sr=Files.readAllLines(site);
        for(String l:sr.subList(1,sr.size())){String[] f=l.split("\\t");int pc=Integer.parseInt(f[0]);if(pass.getOrDefault(pc,0)==(w2?64:32))good.put(pc,new Site(Integer.parseInt(f[1]),Integer.parseInt(f[2]),w2?"PSW":"ACC"));}
        need(good.size()==(w2?4:7),"complete cross-engine site set");
        Map<Integer,Integer> spans=new TreeMap<>();Map<Integer,Set<Integer>> bodies=new TreeMap<>();
        for(String l:rows.subList(1,rows.size())){
            String[] f=l.split("\\t");int pc=Integer.parseInt(f[1]);
            if(f[0].equals("I"))spans.put(pc,Integer.parseInt(f[2]));
            else if(f[0].equals("F")){Set<Integer>b=new TreeSet<>();for(String p:f[2].split(","))b.add(Integer.parseInt(p));bodies.put(pc,b);}
            else throw new Exception("plan row");
        }
        for(var e:spans.entrySet()){
            monitor.checkCancelled();int pc=e.getKey(),n=e.getValue();
            if(getInstructionAt(a(pc))==null)need(new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+n-1)),false).applyTo(currentProgram,monitor),"decode");
            var i=getInstructionAt(a(pc));need(i!=null&&i.getLength()==n&&i.getFlowOverride()==FlowOverride.NONE&&Arrays.equals(i.getBytes(),Arrays.copyOfRange(code,pc,pc+n)),"instruction identity");
        }
        Files.createDirectory(out);int regions=0,sites=0;
        try(BufferedWriter w=Files.newBufferedWriter(out.resolve("audit.tsv"))){
            w.write("stage\tentry\tcall\tstorage\tdirect_consumer_ops\tdependent_ops\tinternal_calls\n");
            for(var e:bodies.entrySet()){
                int root=e.getKey();Set<Integer>b=e.getValue();Map<Integer,Site> selected=new TreeMap<>();
                for(int pc:b)if(good.containsKey(pc))selected.put(pc,good.get(pc));
                if(selected.isEmpty())continue;
                Map<Integer,Integer> internal=new TreeMap<>();Map<Integer,String> typed=new TreeMap<>();
                for(Site s:selected.values()){need(!b.contains(s.target()),"typed target overlaps");typed.put(s.target(),s.reg());}
                for(int pc:b){
                    Instruction i=getInstructionAt(a(pc));if(!i.getFlowType().isCall())continue;
                    for(Address t:i.getFlows()){
                        int dst=(int)t.getOffset();if(b.contains(dst))internal.put(pc,dst);
                        if(typed.containsKey(dst))need(selected.containsKey(pc)&&selected.get(pc).target()==dst,"unqualified call to typed symbol");
                    }
                }
                Set<Integer> targets=new TreeSet<>(internal.values());targets.addAll(typed.keySet());
                need(!targets.contains(root)&&bodies.keySet().containsAll(targets),"target entry");
                AddressSet rb=new AddressSet();for(int pc:b)if(!targets.contains(pc))rb.addRange(a(pc),a(pc+spans.get(pc)-1));
                List<Integer> created=new ArrayList<>();Map<Integer,Function> fs=new TreeMap<>();
                try{
                    for(int t:targets){
                        Function f=currentProgram.getFunctionManager().createFunction(String.format("context_entry_%04x",t),a(t),new AddressSet(a(t),a(t+spans.get(t)-1)),SourceType.USER_DEFINED);
                        need(f!=null,"target symbol");fs.put(t,f);created.add(t);
                    }
                    Function f=currentProgram.getFunctionManager().createFunction(String.format("context_root_%04x",root),a(root),rb,SourceType.USER_DEFINED);
                    need(f!=null,"root");created.add(root);
                    export(f,selected,internal,out,w,"default");
                    for(var t:typed.entrySet()){
                        Function target=fs.get(t.getKey());
                        var ret=new ReturnParameterImpl(ByteDataType.dataType,currentProgram.getRegister(t.getValue()),currentProgram);
                        // Explicit byte return storage only; no claim that implicit inputs
                        // or other side effects have been reconstructed.
                        target.updateFunction(currentProgram.getCompilerSpec().getDefaultCallingConvention().getName(),ret,new ArrayList<Parameter>(),Function.FunctionUpdateType.CUSTOM_STORAGE,true,SourceType.USER_DEFINED);
                        need(target.hasCustomVariableStorage()&&target.getReturn().getVariableStorage().equals(ret.getVariableStorage()),"custom storage");
                    }
                    export(f,selected,internal,out,w,"typed");
                    regions++;sites+=selected.size();w.flush();
                }finally{
                    Collections.reverse(created);for(int pc:created)need(currentProgram.getFunctionManager().removeFunction(a(pc)),"cleanup");
                    need(currentProgram.getFunctionManager().getFunctionCount()==0,"function leaked");
                }
            }
        }
        byte[] after=new byte[code.length];need(currentProgram.getMemory().getBytes(a(0),after)==after.length&&Arrays.equals(code,after),"CODE changed");
        need(regions==(w2?4:1)&&sites==regions,"scope count");
        println("CONSTANT_RETURN_CONTEXT_COMPLETE view="+v+" regions="+regions+" sites="+sites+" code_unchanged=true");
    }
}
