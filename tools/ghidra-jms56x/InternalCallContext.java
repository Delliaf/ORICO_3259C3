// Experimental entry-scoped symbol context, private original only.
// Temporary one-instruction symbols are NOT recovered function bodies or ABI.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class InternalCallContext extends GhidraScript {
    static final Map<String,String> PLANS=Map.of("w1b0","880c3e2045443c8d94537a5c66b1f83a0c5c0d26d08272470709f1af696e6a77","w1b1","72cbcf0954ccd3b82be22913fae18349d11d907fc4233a977b42dea9a6bfadfd","w2","03cc186714d914af774cca112be97227bf72d895a4d742ffbd09bfb8d2c028be");
    void need(boolean b,String s)throws Exception{if(!b)throw new Exception(s);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    Address a(int n){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(n);}
    public void run()throws Exception{
        need(isRunningHeadless(),"headless only");
        String[] args=getScriptArgs();need(args.length==2,"plan and new output");
        Path plan=Path.of(args[0]);List<String> lines=Files.readAllLines(plan);String[] h=lines.get(0).split("\\t");
        String v=h[1];need(h.length==5&&h[0].equals("H")&&h[4].equals("original")&&PLANS.containsKey(v)&&sha(Files.readAllBytes(plan)).equals(PLANS.get(v)),"exact plan");
        int size=Integer.parseInt(h[2]);byte[] code=new byte[size];need(currentProgram.getMemory().getBytes(a(0),code)==size&&sha(code).equals(h[3]),"CODE");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-"+(v.equals("w2")?"W2":"W1")+"-alu-experimental"),"profile");
        need(currentProgram.getFunctionManager().getFunctionCount()==0,"fresh project");
        Map<Integer,Integer> spans=new TreeMap<>();Map<Integer,Set<Integer>> bodies=new TreeMap<>();
        for(String line:lines.subList(1,lines.size())){
            String[] f=line.split("\\t");int pc=Integer.parseInt(f[1]);
            if(f[0].equals("I"))spans.put(pc,Integer.parseInt(f[2]));
            else if(f[0].equals("F")){Set<Integer>b=new TreeSet<>();for(String p:f[2].split(","))b.add(Integer.parseInt(p));bodies.put(pc,b);}
            else throw new Exception("plan row");
        }
        // Decode exact classified instructions; do not infer missing code.
        for(var e:spans.entrySet()){
            monitor.checkCancelled();int pc=e.getKey(),n=e.getValue();
            if(getInstructionAt(a(pc))==null)need(new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+n-1)),false).applyTo(currentProgram,monitor),"decode");
            var i=getInstructionAt(a(pc));need(i!=null&&i.getLength()==n&&i.getFlowOverride()==FlowOverride.NONE&&Arrays.equals(i.getBytes(),Arrays.copyOfRange(code,pc,pc+n)),"instruction identity");
        }
        Path out=Path.of(args[1]);Files.createDirectory(out);Path cdir=Files.createDirectory(out.resolve("c"));
        int regions=0,memberships=0,matched=0,picWarnings=0,complete=0,unexpected=0;
        try(BufferedWriter w=Files.newBufferedWriter(out.resolve("contexts.tsv"))){
            w.write("entry\tinternal_calls\tmatched_calls\textra_calls\tpic_warnings\tcompleted\n");
            for(var e:bodies.entrySet()){
                int root=e.getKey();Set<Integer>b=e.getValue();Map<Integer,Integer> calls=new TreeMap<>();
                for(int p:b){
                    Instruction i=getInstructionAt(a(p));if(!i.getFlowType().isCall())continue;
                    for(Address t:i.getFlows())if(b.contains((int)t.getOffset()))calls.put(p,(int)t.getOffset());
                }
                if(calls.isEmpty())continue;
                regions++;memberships+=calls.size();Set<Integer> targets=new TreeSet<>(calls.values());
                need(!targets.contains(root)&&bodies.keySet().containsAll(targets),"unsupported internal entry");
                AddressSet rb=new AddressSet();for(int p:b)if(!targets.contains(p))rb.addRange(a(p),a(p+spans.get(p)-1));
                List<Integer> created=new ArrayList<>();
                DecompInterface dec=new DecompInterface();
                try{
                    for(int t:targets){
                        Function f=currentProgram.getFunctionManager().createFunction(String.format("context_entry_%04x",t),a(t),new AddressSet(a(t),a(t+spans.get(t)-1)),SourceType.USER_DEFINED);
                        need(f!=null,"target symbol");created.add(t);
                    }
                    Function f=currentProgram.getFunctionManager().createFunction(String.format("context_root_%04x",root),a(root),rb,SourceType.USER_DEFINED);
                    need(f!=null,"root symbol");created.add(root);
                    need(dec.openProgram(currentProgram),"decompiler open");
                    DecompileResults d=dec.decompileFunction(f,60,monitor);
                    int n=0,x=0,pic=0;boolean ok=d.decompileCompleted()&&d.getDecompiledFunction()!=null&&d.getHighFunction()!=null;
                    if(ok){
                        complete++;
                        String c=d.getDecompiledFunction().getC();Files.writeString(cdir.resolve(String.format("%04X.c",root)),c);
                        pic=(int)c.lines().filter(l->l.contains("Possible PIC construction")).count();
                        Set<Integer> seen=new TreeSet<>();var it=d.getHighFunction().getPcodeOps();
                        while(it.hasNext()){
                            PcodeOp op=it.next();if(op.getOpcode()!=PcodeOp.CALL)continue;
                            int p=(int)op.getSeqnum().getTarget().getOffset();if(!calls.containsKey(p))continue;
                            long dst=op.getInput(0).getOffset();if(dst==calls.get(p)&&seen.add(p))n++;else x++;
                        }
                    }
                    matched+=n;unexpected+=x;picWarnings+=pic;
                    w.write(root+"\t"+calls.size()+"\t"+n+"\t"+x+"\t"+pic+"\t"+(ok?1:0)+"\n");w.flush();
                }finally{
                    dec.dispose();Collections.reverse(created);
                    for(int p:created)need(currentProgram.getFunctionManager().removeFunction(a(p)),"cleanup");
                    need(currentProgram.getFunctionManager().getFunctionCount()==0,"function leaked");
                }
            }
        }
        byte[] after=new byte[size];need(currentProgram.getMemory().getBytes(a(0),after)==size&&Arrays.equals(code,after),"CODE changed");
        println("INTERNAL_CALL_CONTEXT_RESULT view="+v+" regions="+regions+" completed="+complete+" memberships="+memberships+" matched="+matched+" extra="+unexpected+" pic_warnings="+picWarnings+" code_unchanged=true");
    }
}
