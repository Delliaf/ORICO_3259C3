// Synthetic-only Ghidra transaction API probe. Never run on an owner image.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CodeUnit;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

public class W2AnnotationEnvironmentProbe extends GhidraScript {
    private static final String SYNTHETIC = "12438defd566a4831d9bcf315dbfb7e1d56eb4701ab0fbf78217694ad68086c3";
    private void need(boolean yes, String reason) throws Exception {
        if (!yes) throw new Exception(reason);
    }
    public void run() throws Exception {
        need(isRunningHeadless(), "headless isolated project required");
        need(getScriptArgs().length == 0, "no external inputs allowed");
        need(currentProgram.getLanguageID().toString().equals("8051:BE:16:JMS56x-W2-alu-experimental"), "wrong profile");
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        var a = space.getAddress(0);
        var b = space.getAddress(1);
        byte[] code = new byte[0xdf65];
        need(currentProgram.getMemory().getBytes(a, code) == code.length, "short synthetic read");
        need(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code)).equals(SYNTHETIC), "synthetic identity required");
        var listing = currentProgram.getListing();
        String first = listing.getComment(CodeUnit.PRE_COMMENT, a);
        String second = listing.getComment(CodeUnit.PRE_COMMENT, b);
        need(first == null && second == null, "fresh synthetic project required");
        int functions = currentProgram.getFunctionManager().getFunctionCount();
        end(true);
        need(currentProgram.getCurrentTransactionInfo() == null, "outer transaction remains");
        int tx = currentProgram.startTransaction("synthetic annotation commit");
        boolean commit = false;
        try {
            monitor.checkCancelled();
            listing.setComment(a, CodeUnit.PRE_COMMENT, "probe retained comment");
            need(Objects.equals(listing.getComment(CodeUnit.PRE_COMMENT, a), "probe retained comment"), "commit readback");
            commit = true;
        } finally { currentProgram.endTransaction(tx, commit); }
        need(currentProgram.getCurrentTransactionInfo() == null, "commit left transaction");
        need(Objects.equals(listing.getComment(CodeUnit.PRE_COMMENT, a), "probe retained comment"), "commit persistence");
        tx = currentProgram.startTransaction("synthetic annotation rollback");
        try {
            monitor.checkCancelled();
            listing.setComment(a, CodeUnit.PRE_COMMENT, "probe replaced comment");
            listing.setComment(b, CodeUnit.PRE_COMMENT, "probe temporary comment");
            need(Objects.equals(listing.getComment(CodeUnit.PRE_COMMENT, a), "probe replaced comment"), "rollback fixture a");
            need(Objects.equals(listing.getComment(CodeUnit.PRE_COMMENT, b), "probe temporary comment"), "rollback fixture b");
        } finally { currentProgram.endTransaction(tx, false); }
        need(currentProgram.getCurrentTransactionInfo() == null, "rollback left transaction");
        need(Objects.equals(listing.getComment(CodeUnit.PRE_COMMENT, a), "probe retained comment"), "rollback did not restore existing comment");
        need(listing.getComment(CodeUnit.PRE_COMMENT, b) == null, "rollback did not remove new comment");
        byte[] after = new byte[code.length];
        need(currentProgram.getMemory().getBytes(a, after) == after.length && Arrays.equals(code, after), "CODE changed");
        need(currentProgram.getFunctionManager().getFunctionCount() == functions, "function count changed");
        monitor.checkCancelled();
        println("W2_SYNTHETIC_ANNOTATION_API_PASS commit=true rollback=true code_unchanged=true functions_unchanged=true");
    }
}
