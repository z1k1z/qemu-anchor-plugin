// Append comments from a local Anchor annotations v1 JSON file.
// Headless arguments: path/to/annotations.json [absolute]
//@category Anchor
//@menupath Tools.Anchor.Import comments

import java.io.File;
import java.io.Reader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.regex.Pattern;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;

public class AnchorImport extends GhidraScript {
    private static final Pattern HEX = Pattern.compile("0[xX][0-9a-fA-F]{1,16}");

    private static String basename(String path) {
        String name = path.replace('\\', '/');
        return name.substring(name.lastIndexOf('/') + 1);
    }

    private static String string(JsonObject obj, String name) {
        JsonElement v = obj.get(name);
        return v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isString()
            ? v.getAsString() : null;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File file = args.length > 0 ? new File(args[0]) : askFile("Open Anchor annotations", "Open");
        if (!file.isFile() || file.length() > (64L << 20)) {
            throw new IllegalArgumentException("Expected a JSON file of at most 64 MiB");
        }
        JsonObject doc;
        try (Reader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            doc = JsonParser.parseReader(reader).getAsJsonObject();
        }
        if (!"anchor.annotations".equals(string(doc, "format")) || !doc.has("version") ||
            !"1".equals(doc.get("version").toString()) || !doc.has("items") || !doc.get("items").isJsonArray()) {
            throw new IllegalArgumentException("Expected Anchor annotations v1");
        }
        boolean absolute = args.length > 1 && "absolute".equals(args[1]);
        if (args.length == 0) {
            for (JsonElement element : doc.getAsJsonArray("items")) {
                if (element.isJsonObject() && element.getAsJsonObject().has("module") &&
                    element.getAsJsonObject().get("module").isJsonNull()) {
                    absolute = askYesNo("Anchor", "Import absolute addresses without a module?\n" +
                        "Choose Yes only for an image loaded at the same addresses.");
                    break;
                }
            }
        }
        String exe = currentProgram.getExecutablePath();
        String module = basename(exe == null || exe.isEmpty() ? currentProgram.getName() : exe);
        Listing listing = currentProgram.getListing();
        Address imageBase = currentProgram.getImageBase();
        AddressSpace space = imageBase.getAddressSpace();
        int added = 0, skipped = 0;
        for (JsonElement element : doc.getAsJsonArray("items")) {
            monitor.checkCancelled();
            skipped++;
            if (!element.isJsonObject()) continue;
            JsonObject item = element.getAsJsonObject();
            String text = string(item, "comment");
            if (text == null || text.isBlank() || text.length() > 4000) continue;
            String name = string(item, "module");
            String offset;
            BigInteger base;
            if (name != null && !name.isBlank()) {
                if (!module.equalsIgnoreCase(basename(name))) continue;
                offset = string(item, "rva");
                base = imageBase.getOffsetAsBigInteger();
            } else if (absolute && item.has("module") && item.get("module").isJsonNull()) {
                offset = string(item, "va");
                base = BigInteger.ZERO;
            } else {
                continue;
            }
            if (offset == null || !HEX.matcher(offset).matches()) continue;
            BigInteger value = base.add(new BigInteger(offset.substring(2), 16));
            if (value.signum() < 0 || value.bitLength() > space.getSize()) continue;
            Address addr = space.getAddress(value.longValue());
            if (!currentProgram.getMemory().contains(addr)) continue;
            // Keep trace text literal, including Ghidra's annotation delimiters.
            String line = "[Anchor] " + text.replaceAll("[\\p{C}\\p{Z}\\s]+", " ").strip().replace("{@", "{ @");
            String old = listing.getComment(CommentType.PRE, addr);
            if (old != null && Arrays.asList(old.split("\\R")).contains(line)) continue;
            listing.setComment(addr, CommentType.PRE, old == null || old.isEmpty() ? line : old + "\n" + line);
            added++;
            skipped--;
        }
        println("[Anchor] appended " + added + " comments, skipped " + skipped);
    }
}
