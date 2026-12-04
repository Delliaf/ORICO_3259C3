// Build only explicitly provided CODE intervals; unknown ROM has no bytes.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import java.nio.file.*;
import java.io.*;
import java.security.*;
import java.util.*;

public class SparseCode extends GhidraScript {
    public void run() throws Exception {
        Path map=Path.of(getScriptArgs()[0]);
        Memory memory=currentProgram.getMemory();
        AddressSpace space=currentProgram.getAddressFactory().getDefaultAddressSpace();
        var rows=Files.readAllLines(map);
        if(rows.isEmpty()) throw new Exception("missing CODE map");
        int count=0;
        for(String row:rows) {
            String[] f=row.split("\t",-1);
            if(f.length!=5) throw new Exception("bad interval");
            int start=Integer.parseInt(f[0]), size=Integer.parseInt(f[1]);
            if(start<0 || size<1 || start>65536-size) throw new Exception("bad interval bounds");
            Address addr=space.getAddress(start);
            boolean unknown=f[2].equals("rom-unresolved");
            byte[] data=null;
            if(!unknown) {
                data=Files.readAllBytes(map.getParent().resolve(f[3]));
                String hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
                if(data.length!=size || !hash.equals(f[4])) throw new Exception("segment hash mismatch");
            }
            MemoryBlock b;
            if(count==0) {
                if(!f[2].equals("window")) throw new Exception("first interval must be window");
                b=memory.getBlock(addr);
                if(b==null || !b.getStart().equals(addr) || b.getSize()!=size || !b.isInitialized())
                    throw new Exception("raw loader map mismatch");
                byte[] actual=new byte[size];
                if(memory.getBytes(addr,actual)!=size || !Arrays.equals(actual,data))
                    throw new Exception("raw loader content mismatch");
                b.setName("SPI_WINDOW");
            } else if(unknown) {
                b=memory.createUninitializedBlock("ROM_UNRESOLVED_"+count,addr,size,false);
            } else {
                if(!f[2].equals("rom-bytes")) throw new Exception("invalid kind");
                b=memory.createInitializedBlock("ROM_LOCAL_"+count,addr,new ByteArrayInputStream(data),size,monitor,false);
            }
            b.setRead(!unknown); b.setWrite(false); b.setExecute(!unknown);
            if(b.isInitialized()==unknown || b.isExecute()==unknown)
                throw new Exception("incorrect ROM permissions");
            println("CODE_INTERVAL "+b.getName()+" "+b.getStart()+" size="+size+" initialized="+b.isInitialized());
            count++;
        }
        // No guessed blocks or zero-filled holes in CODE.
        int actual=0;
        for(MemoryBlock b:memory.getBlocks())
            if(b.getStart().getAddressSpace().equals(space)) actual++;
        if(actual!=count) throw new Exception("unexpected CODE blocks: "+actual);
        println("SPARSE_CODE_PASS intervals="+count);
    }
}
