// Actual Ghidra P-code vs the separately executed native emulator vectors.
import ghidra.app.script.GhidraScript;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.program.model.address.*;
import java.io.*;
public class NativeALUCompare extends GhidraScript {
    int reg(EmulatorHelper e,String s){return e.readRegister(s).intValue();}
    public void run()throws Exception{
        if(!currentProgram.getLanguageID().toString().contains("-alu-experimental"))throw new Exception("wrong profile");
        String[] args=getScriptArgs();int stride=Integer.parseInt(args[1]),total=0,cases=0;
        if(stride<1)throw new Exception("stride");
        EmulatorHelper e=new EmulatorHelper(currentProgram);
        try(DataInputStream d=new DataInputStream(new BufferedInputStream(new FileInputStream(args[0])))){
            while(true){
                int hi=d.read();if(hi<0)break;
                int pc=(hi<<8)|d.readUnsignedByte(),a=d.readUnsignedByte(),b=d.readUnsignedByte(),psw=d.readUnsignedByte();
                int ea=d.readUnsignedByte(),eb=d.readUnsignedByte(),ep=d.readUnsignedByte(),next=d.readUnsignedShort();
                if(total++%stride!=0)continue;
                e.writeRegister("ACC",a);e.writeRegister("B",b);e.writeRegister("PSW",psw);e.writeRegister(e.getPCRegister(),pc);
                if(!e.step(monitor))throw new Exception("step "+Integer.toHexString(pc)+": "+e.getLastError());
                int ga=reg(e,"ACC"),gb=reg(e,"B"),gp=reg(e,"PSW"),gn=(int)e.getExecutionAddress().getOffset();
                if(ga!=ea||gb!=eb||gp!=ep||gn!=next)
                    throw new Exception(String.format("ALU mismatch pc=%04X A=%02X B=%02X PSW=%02X expected=%02X/%02X/%02X/%04X got=%02X/%02X/%02X/%04X",pc,a,b,psw,ea,eb,ep,next,ga,gb,gp,gn));
                cases++;
            }
        }finally{e.dispose();}
        if(total!=590592||cases!=(total+stride-1)/stride)throw new Exception("reference row count "+total);
        println("NATIVE_ALU_COMPARE_PASS cases="+cases+" total="+total+" stride="+stride);
    }
}
