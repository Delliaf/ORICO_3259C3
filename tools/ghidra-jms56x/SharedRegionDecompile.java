// W1/W2 local batch decompilation of entry-scoped candidate bodies with shared tails.
// No inferred ABI promoted to verified. Preserve original bytes and report failures.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.pcode.*;
import java.util.*;
import java.nio.file.*;
import java.security.*;
import java.io.*;

public class SharedRegionDecompile extends GhidraScript {
    record Body(int entry,String name,TreeMap<Integer,Integer> instructions){}
    record Label(int entry,String name,String provenance,String kind){}
    Address a(int pc){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(pc);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
    String clean(String s){return s==null?"":s.replaceAll("[\\r\\n\\t]+"," ");}
    void decode(int pc,int length)throws Exception{
        Instruction i=getInstructionAt(a(pc));
        if(i==null){
            DisassembleCommand cmd=new DisassembleCommand(a(pc),new AddressSet(a(pc),a(pc+length-1)),false);
            need(cmd.applyTo(currentProgram,monitor),"decode "+pc);
            i=getInstructionAt(a(pc));
        }
        need(i!=null&&i.getLength()==length,"instruction mismatch "+pc);
    }
    public void run()throws Exception{
        String lang=currentProgram.getLanguageID().toString();
        boolean w1=lang.equals("8051:BE:16:JMS56x-W1-alu-experimental");
        need(w1||lang.equals("8051:BE:16:JMS56x-W2-alu-experimental"),"ALU profile required");
        String[] args=getScriptArgs();need(args.length==3||args.length==4,"plan, expected SHA256, new output, optional timeout seconds");
        int timeout=args.length==4?Integer.parseInt(args[3]):15;
        need(timeout>=15&&timeout<=120,"timeout range");
        Path plan=Path.of(args[0]);need(sha(Files.readAllBytes(plan)).equals(args[1]),"plan identity");
        List<String> rows=Files.readAllLines(plan);String[] h=rows.get(0).split("\t");
        need(h.length==4&&h[0].equals("H")&&h[3].matches("[0-9a-f]{64}"),"header");
        int bank=Integer.parseInt(h[1]);need(bank==0||bank==1,"bank");
        need(w1||bank==0,"logical W2 view index");
        int size=w1?(bank==0?44540:10236):0xdf65;
        String expected=w1?(bank==0?"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac":"dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac"):"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54";
        byte[] code=new byte[size];
        need(currentProgram.getMemory().getBytes(a(0),code)==size,"CODE read");
        need(sha(code).equals(h[2])&&h[2].equals(expected),"baseline mismatch");
        TreeMap<Integer,Body> bodies=new TreeMap<>();TreeMap<Integer,Label> labels=new TreeMap<>();
        Set<String> names=new HashSet<>();
        for(String row:rows.subList(1,rows.size())){
            String[] f=row.split("\t",-1);int pc=Integer.parseInt(f[1]);
            need(pc>=0&&pc<size&&f[2].matches("[A-Za-z_][A-Za-z0-9_]*"),"entry/name");
            if(f[0].equals("L")){
                need(false,"region plan must not contain labels");
                need(labels.put(pc,new Label(pc,f[2],f[3],f[4]))==null,"duplicate label");
            }else if(f[0].equals("F")){
                need(f.length==4&&names.add(f[2]),"function name");
                TreeMap<Integer,Integer> ins=new TreeMap<>();BitSet occupied=new BitSet(size);
                for(String pair:f[3].split(",")){
                    String[] v=pair.split(":");int p=Integer.parseInt(v[0]),n=Integer.parseInt(v[1]);
                    need(p>=0&&n>=1&&n<=3&&p+n<=size&&(occupied.nextSetBit(p)<0||occupied.nextSetBit(p)>=p+n),"overlapping body");
                    occupied.set(p,p+n);ins.put(p,n);
                }
                need(ins.containsKey(pc)&&bodies.put(pc,new Body(pc,f[2],ins))==null,"function entry");
            }else throw new Exception("plan row");
        }
        Path out=Path.of(args[2]);Files.createDirectory(out);Path cdir=Files.createDirectory(out.resolve("c"));
        // Decode only listed instruction spans; do not auto-analyze data.
        for(Body b:bodies.values())for(var e:b.instructions.entrySet())decode(e.getKey(),e.getValue());
        int completed=0,failed=0,edges=0,insCount=0,memRows=0;
        DecompInterface dec=new DecompInterface();
        try(BufferedWriter manifest=Files.newBufferedWriter(out.resolve("functions.tsv"));
            BufferedWriter calls=Files.newBufferedWriter(out.resolve("calls.tsv"));
            BufferedWriter memory=Files.newBufferedWriter(out.resolve("memory.tsv"));
            BufferedWriter cfg=Files.newBufferedWriter(out.resolve("edges.tsv"))){
            manifest.write("entry\tname\tinstructions\tstatus\tc_chars\tdefault_abi_unverified\tdiagnostic\n");
            calls.write("entry\tcaller\ttarget\tpartitioned_target\n");
            memory.write("entry\tpc\toperation\tspace\twidth\n");
            cfg.write("entry\tsource\ttarget\tkind\ttarget_in_region\n");
            need(dec.openProgram(currentProgram),"decompiler open");
            for(Body b:bodies.values()){
                monitor.checkCancelled();
            AddressSet body=new AddressSet();int returns=0;
            for(var e:b.instructions.entrySet()){
                int pc=e.getKey();Instruction i=getInstructionAt(a(pc));body.addRange(a(pc),a(pc+e.getValue()-1));
                need(!i.getFlowType().isComputed()&&i.getFlowOverride()==FlowOverride.NONE,"computed or overridden body");
                if(i.getFlowType().isTerminal()){need((code[pc]&255)==0x22,"nonordinary terminal");returns++;}
                Address fall=i.getFallThrough();
                if(fall!=null)need(b.instructions.containsKey((int)fall.getOffset()),"fall outside body "+pc);
                for(Address t:i.getFlows())if(!i.getFlowType().isCall())need(b.instructions.containsKey((int)t.getOffset()),"branch outside body "+pc);
            }
            need(returns>0&&currentProgram.getFunctionManager().getFunctionCount()==0&&getFunctionAt(a(b.entry))==null,"return/fresh program");
            Function f=currentProgram.getFunctionManager().createFunction(b.name,a(b.entry),body,SourceType.USER_DEFINED);
            need(f!=null,"create function "+b.name);
            f.setComment("W07 entry-scoped region; shared tails are included. Default ABI unverified. No global ownership implied.");
                insCount+=b.instructions.size();
                for(int pc:b.instructions.keySet()){
                    Instruction i=getInstructionAt(a(pc));
                    for(Address t:i.getFlows())cfg.write(String.format("%04X\t%04X\t%04X\t%s\t%b\n",b.entry,pc,t.getOffset(),i.getFlowType().isCall()?"call":"branch",b.instructions.containsKey((int)t.getOffset())));
                    Address ft=i.getFallThrough();
                    if(ft!=null)cfg.write(String.format("%04X\t%04X\t%04X\t%s\t%b\n",b.entry,pc,ft.getOffset(),i.getFlowType().isCall()?"barrier":"fall",b.instructions.containsKey((int)ft.getOffset())));
                    if(i.getFlowType().isCall())for(Address t:i.getFlows()){
                        calls.write(String.format("%04X\t%04X\t%04X\t%b\n",b.entry,pc,t.getOffset(),bodies.containsKey((int)t.getOffset())));edges++;
                    }
                    for(PcodeOp op:i.getPcode()){
                        if(op.getOpcode()!=PcodeOp.LOAD&&op.getOpcode()!=PcodeOp.STORE)continue;
                        need(op.getInput(0).isConstant(),"memory space ID");
                        AddressSpace sp=currentProgram.getAddressFactory().getAddressSpace((int)op.getInput(0).getOffset());
                        need(sp!=null,"memory space");
                        int width=op.getOpcode()==PcodeOp.LOAD?op.getOutput().getSize():op.getInput(2).getSize();
                        memory.write(String.format("%04X\t%04X\t%s\t%s\t%d\n",b.entry,pc,op.getMnemonic(),sp.getName(),width));memRows++;
                    }
                }
                DecompileResults d=dec.decompileFunction(f,timeout,monitor);
                if(d.decompileCompleted()&&d.getDecompiledFunction()!=null){
                    String c=d.getDecompiledFunction().getC();
                    need(!c.isBlank(),"empty C");
                    String prefix="/* W07 ANALYSIS ONLY. Default ABI unverified. Entry-specific overlapping "+(w1?"W1":"W2")+" region, not global function ownership or physical mapping. See memory.tsv for distinct address spaces. Not compilable replacement firmware. */\n";
                    Files.writeString(cdir.resolve(String.format("%04X_%s.c",b.entry,b.name)),prefix+c);
                    manifest.write(String.format("%04X\t%s\t%d\tcompleted\t%d\ttrue\t%s\n",b.entry,b.name,b.instructions.size(),c.length(),clean(d.getErrorMessage())));completed++;
                }else{
                    manifest.write(String.format("%04X\t%s\t%d\tfailed\t0\ttrue\t%s\n",b.entry,b.name,b.instructions.size(),clean(d.getErrorMessage())));failed++;
                }
                need(currentProgram.getFunctionManager().removeFunction(a(b.entry)),"remove temporary function");
                need(currentProgram.getFunctionManager().getFunctionCount()==0,"function leaked across entries");
                dec.flushCache();
            }
        }finally{dec.dispose();}
        byte[] after=new byte[size];need(currentProgram.getMemory().getBytes(a(0),after)==size&&Arrays.equals(code,after),"CODE mutation");
        println("SHARED_REGION_DECOMPILE_PASS bank="+bank+" functions="+bodies.size()+" completed="+completed+" failed="+failed+" labels="+labels.size()+" instructions="+insCount+" call_edges="+edges+" memory_rows="+memRows+" code_unchanged=true");
    }
}
