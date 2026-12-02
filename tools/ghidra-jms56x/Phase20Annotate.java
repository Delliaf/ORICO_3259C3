// Apply verified analysis metadata to a fresh W2 project, never firmware bytes.
// Dispatch graph exported by phase20_plan.py remains the authoritative sidecar.
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

public class Phase20Annotate extends GhidraScript {
    int copies=0,switches=0,callbacks=0,movc=0,tableRefs=0,dataBytes=0;
    Address addr(int p){return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);}
    int n(String s){return Integer.parseInt(s);}
    void need(boolean b,String why)throws Exception{if(!b)throw new Exception(why);}
    void comment(int p,String s){currentProgram.getListing().setComment(addr(p),CodeUnit.PRE_COMMENT,s);}
    Instruction insn(int p,int len)throws Exception{
        Instruction i=getInstructionAt(addr(p));
        if(i==null){
            DisassembleCommand cmd=new DisassembleCommand(addr(p),new AddressSet(addr(p),addr(p+len-1)),false);
            need(cmd.applyTo(currentProgram,monitor),"disassemble "+Integer.toHexString(p)+": "+cmd.getStatusMsg());
            i=getInstructionAt(addr(p));
        }
        need(i!=null && i.getLength()==len,"instruction extent mismatch");
        return i;
    }
    void data(int p,DataType dt)throws Exception{
        need(currentProgram.getListing().getInstructionContaining(addr(p))==null,"code/data conflict");
        need(currentProgram.getListing().getDefinedDataContaining(addr(p))==null,"pre-existing data");
        Data d=createData(addr(p),dt);
        need(d!=null && d.getLength()==dt.getLength(),"data creation failed");
        dataBytes+=d.getLength();
    }
    void edge(int from,int to)throws Exception{
        currentProgram.getReferenceManager().addMemoryReference(addr(from),addr(to),RefType.DATA,SourceType.ANALYSIS,0);
        tableRefs++;
    }
    public void run()throws Exception{
        need(Set.of("8051:BE:16:JMS56x-W2-experimental","8051:BE:16:JMS56x-W2-SP-experimental","8051:BE:16:JMS56x-W2-alu-experimental").contains(currentProgram.getLanguageID().toString()),"strict W2 language required");
        List<String> rows=Files.readAllLines(Path.of(getScriptArgs()[0]));
        String[] h=rows.get(0).split("\t");need(h[0].equals("H"),"missing identity");
        byte[] b=new byte[n(h[2])];
        need(currentProgram.getMemory().getBytes(addr(0),b)==b.length,"CODE read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b)).equals(h[1]),"CODE hash mismatch");
        // Define inline data first, never clear already discovered code.
        for(String line:rows.subList(1,rows.size())){
            String[] f=line.split("\t",-1);if(!f[0].equals("C")&&!f[0].equals("S"))continue;
            int start=n(f[2]),end=n(f[3]);
            for(int p=start;p<end;p++){
                need(currentProgram.getListing().getInstructionContaining(addr(p))==null,"inline conflicts with code");
                need(currentProgram.getListing().getDefinedDataContaining(addr(p))==null,"inline conflicts with defined data");
            }
        }
        for(String line:rows.subList(1,rows.size())){
            String[] f=line.split("\t",-1);int p=n(f[1]);
            if(f[0].equals("C")){
                int start=n(f[2]),end=n(f[3]);
                data(start,new ArrayDataType(ByteDataType.dataType,4,1));
                createLabel(addr(start),String.format("jm_inline4_%04X",p),true);
                Instruction call=insn(p,3);
                call.setFallThrough(addr(end));
                need(addr(end).equals(call.getFallThrough()),"copy continuation not applied");
                comment(p,"W01 Phase20: LCALL consumes four inline CODE bytes; continuation at "+addr(end)+". Analysis-only fallthrough override.");
                copies++;
            }else if(f[0].equals("S")){
                int q=n(f[2]),end=n(f[3]),width=n(f[5])/8;
                createLabel(addr(q),String.format("jm_switch%d_%04X",width*8,p),true);
                for(String x:f[7].split(",")){
                    String[] kv=x.split(":");
                    data(q,WordDataType.dataType);edge(q,n(kv[1]));q+=2;
                    data(q,width==1?ByteDataType.dataType:WordDataType.dataType);q+=width;
                }
                data(q,WordDataType.dataType);q+=2; // zero terminator
                data(q,WordDataType.dataType);edge(q,n(f[6]));q+=2;
                need(q==end,"switch table extent");
                Instruction call=insn(p,3);
                call.setFallThrough(null);
                need(call.getFallThrough()==null,"switch false fallthrough not removed");
                comment(p,"W01 Phase20: inline switch consumes caller return; table data and target references defined. See dispatch.json for case edges; no global reachability claim.");
                switches++;
            }else if(f[0].equals("D")){
                insn(p,3);
                comment(p,"W01 Phase20: "+f[3]+" via R2:R1 from IRAM "+f[4]+"; "+f[5].split(",").length+" literal candidates. Incomplete; no speculative direct call references.");
                callbacks++;
            }else if(f[0].equals("M")){
                insn(p,1);
                comment(p,"W01 Phase20 MOVC origin (conditional): "+f[2]+"; "+f[3]);
                movc++;
            }
        }
        for(int[] hptr:new int[][]{{0x5a62,0},{0x5a93,1},{0x5ab9,2},{0x5ae6,3}}){
            String[] names={"jm_inline_copy4","jm_switch_key8","jm_switch_key16","jm_callback_tail"};
            createLabel(addr(hptr[0]),names[hptr[1]],true);
        }
        // Phase21 candidate labels only; do not model hardware behavior or default return ABI.
        createLabel(addr(0xa22a),"jm_spi_pio_sequence_candidate",true);
        comment(0xa22a,"W01 Phase21: synthetic traces support XDATA 7140 FIFO, 7141 readback index, 714C start/poll, 7150..7153 readback. Comparative roles, not silicon proof.");
        createLabel(addr(0xd954),"jm_spi_start_candidate",true);
        createLabel(addr(0xdede),"jm_spi_wait_candidate",true);
        comment(0xdede,"W01 Phase21: no return under permanent-busy harness limit; not a proven device timeout.");
        need(copies==17 && switches==4 && callbacks==9 && movc==43 && tableRefs==51 && dataBytes==231,"unexpected annotation counts");
        println("PHASE20_ANNOTATE_PASS copies="+copies+" switches="+switches+" callbacks="+callbacks+" movc="+movc+" data_bytes="+dataBytes+" table_refs="+tableRefs);
    }
}
