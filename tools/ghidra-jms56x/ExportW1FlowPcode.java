// Recursive candidate CFG extraction from exact original W1, without auto-analysis.
// All generated instructions/P-code stay in the private lab.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class ExportW1FlowPcode extends GhidraScript {
    Address a(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String vn(Varnode v){return v==null?"-":v.getAddress().getAddressSpace().getName()+":"+Long.toUnsignedString(v.getOffset(),16)+":"+v.getSize();}
    boolean valid(int p,int size,BitSet data){return p>=0&&p<size&&!data.get(p);}
    void runRoot(int p,TreeSet<Integer> todo,int size,BitSet data){if(valid(p,size,data))todo.add(p);}
    public void run()throws Exception{
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W1-alu-experimental"),"W1 ALU profile required");
        String[] args=getScriptArgs();need(args.length==2,"output and plan required");
        List<String> rows=Files.readAllLines(Path.of(args[1]));
        String[] h=rows.get(0).split("\\t");need(h.length==4&&h[0].equals("H"),"plan header");
        int bank=Integer.parseInt(h[1]),size=Integer.parseInt(h[2]);
        need(bank==0&&size==44540||bank==1&&size==10236,"W1 view size");
        byte[] code=new byte[size];need(currentProgram.getMemory().getBytes(a(0),code)==size,"CODE read");
        String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code));
        need(digest.equals(h[3])&&digest.equals(bank==0?"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac":"dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac"),"baseline mismatch");
        BitSet data=new BitSet(size);
        Map<Integer,List<Integer>> special=new TreeMap<>();
        TreeSet<Integer> roots=new TreeSet<>();
        for(String line:rows.subList(1,rows.size())){
            String[] f=line.split("\\t",-1);int p=Integer.parseInt(f[1]);
            if(f[0].equals("D")){
                int z=Integer.parseInt(f[2]);need(p>=0&&p<z&&z<=size&&(data.nextSetBit(p)<0||data.nextSetBit(p)>=z),"data range");
                data.set(p,z);
            }else if(f[0].equals("R")){need(valid(p,size,data),"root in data");roots.add(p);}
            else if(f[0].equals("C")){
                int a=Integer.parseInt(f[2]),b=Integer.parseInt(f[3]);
                need(bank==0&&p>=0&&p+3==a&&a<b&&b<=size&&data.nextClearBit(a)>=b&&(code[p]&255)==0x12,"special call");
                List<Integer> ts=new ArrayList<>();for(String t:f[4].split(",")){int q=Integer.parseInt(t);need(valid(q,size,data),"special target");ts.add(q);}special.put(p,ts);
            }else throw new Exception("plan row");
        }
        Path out=Path.of(args[0]);Files.createDirectory(out);
        TreeSet<Integer> todo=new TreeSet<>(roots),seen=new TreeSet<>();
        BitSet occupied=new BitSet(size);int conflicts=0,edges=0,ops=0,unresolved=0;
        try(BufferedWriter w=Files.newBufferedWriter(out.resolve("pcode.tsv"))){
            w.write("H\t"+digest+"\t"+size+"\n");
            for(AddressSpace sp:currentProgram.getAddressFactory().getAllAddressSpaces())w.write("S\t"+Integer.toUnsignedString(sp.getSpaceID())+"\t"+sp.getName()+"\n");
            for(String r:new String[]{"ACC","B","PSW","SP","DPTR"}){
                var reg=currentProgram.getRegister(r);need(reg!=null,"missing "+r);w.write("R\t"+r+"\t"+reg.getAddress().getAddressSpace().getName()+":"+Long.toUnsignedString(reg.getAddress().getOffset(),16)+":"+reg.getMinimumByteSize()+"\n");
            }
            for(int p:roots)w.write("T\t"+p+"\n");
            while(!todo.isEmpty()){
                monitor.checkCancelled();int p=todo.pollFirst();if(!seen.add(p))continue;
                if(!valid(p,size,data)||occupied.get(p)){conflicts++;w.write("X\t"+p+"\tconflict\n");continue;}
                DisassembleCommand cmd=new DisassembleCommand(a(p),new AddressSet(a(p),a(Math.min(size-1,p+2))),false);
                if(!cmd.applyTo(currentProgram,monitor)){unresolved++;w.write("X\t"+p+"\tdisassemble\n");continue;}
                Instruction i=getInstructionAt(a(p));
                if(i==null||p+i.getLength()>size||data.nextSetBit(p)>=0&&data.nextSetBit(p)<p+i.getLength()||occupied.nextSetBit(p)>=0&&occupied.nextSetBit(p)<p+i.getLength()){
                    conflicts++;w.write("X\t"+p+"\tspan\n");continue;
                }
                occupied.set(p,p+i.getLength());PcodeOp[] pc=i.getPcode();ops+=pc.length;
                w.write("I\t"+p+"\t"+i.getLength()+"\t"+i.getFlowType()+"\n");
                for(int k=0;k<pc.length;k++){
                    PcodeOp op=pc[k];w.write("P\t"+p+"\t"+k+"\t"+op.getMnemonic()+"\t"+vn(op.getOutput()));
                    for(Varnode v:op.getInputs())w.write("\t"+vn(v));w.write("\n");
                }
                List<Integer> sp=special.get(p);
                if(sp!=null){
                    for(int t:sp){w.write("E\t"+p+"\t"+t+"\tbarrier\n");edges++;runRoot(t,todo,size,data);}
                    for(Address t:i.getFlows())if(t.getAddressSpace().equals(a(0).getAddressSpace())){
                        int q=(int)t.getOffset();w.write("E\t"+p+"\t"+q+"\tbarrier\n");edges++;runRoot(q,todo,size,data);
                    }
                }else{
                    for(Address t:i.getFlows())if(t.getAddressSpace().equals(a(0).getAddressSpace())){
                        int q=(int)t.getOffset();w.write("E\t"+p+"\t"+q+"\t"+(i.getFlowType().isCall()?"call":"branch")+"\n");edges++;runRoot(q,todo,size,data);
                    }
                    Address f=i.getFallThrough();
                    if(f!=null){int q=(int)f.getOffset();w.write("E\t"+p+"\t"+q+"\t"+(i.getFlowType().isCall()?"barrier":"fall")+"\n");edges++;runRoot(q,todo,size,data);}
                    if(i.getFlowType().isComputed()){unresolved++;w.write("X\t"+p+"\tcomputed\n");}
                }
            }
        }
        println("W1_FLOW_EXPORT_PASS bank="+bank+" visited="+seen.size()+" bytes="+occupied.cardinality()+" ops="+ops+" edges="+edges+" conflicts="+conflicts+" unresolved="+unresolved);
    }
}
