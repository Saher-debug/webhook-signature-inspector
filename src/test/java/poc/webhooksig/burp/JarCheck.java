package poc.webhooksig.burp;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.TreeSet;
import java.util.jar.JarFile;
import java.util.spi.ToolProvider;

/** Checks the finished JAR: its contents, the classes it uses, and that the core is unchanged. */
public final class JarCheck {
    static boolean failed;
    static void result(boolean ok, String s) { if (!ok) failed = true; System.out.println((ok ? "  ok    " : "  FAIL  ") + s); }

    public static void main(String[] a) throws Exception {
        TreeSet<String> foreign = new TreeSet<>();
        boolean entry = false;
        try (JarFile j = new JarFile(a[0])) {
            for (var e : java.util.Collections.list(j.entries())) {
                if (e.isDirectory() || e.getName().equals("META-INF/MANIFEST.MF")) continue;
                if (!e.getName().startsWith("poc/webhooksig/")) foreign.add(e.getName());
                if (e.getName().endsWith("/WebhookSignatureExtension.class")) entry = true;
                if (e.getName().endsWith(".class")) try (var in = j.getInputStream(e)) { byte[] b = in.readNBytes(8); if (b[7] != 61) foreign.add(e.getName() + " is not Java 17"); }
            }
        }
        result(foreign.isEmpty(), foreign.isEmpty() ? "contains only this project's Java 17 classes; Burp's API is not bundled" : "unexpected: " + foreign);
        result(entry, "contains the extension's entry class");

        StringWriter w = new StringWriter();
        ToolProvider.findFirst("jdeps").orElseThrow().run(new PrintWriter(w), new PrintWriter(w), "-v", "--ignore-missing-deps", "--multi-release", "base", a[0]);
        TreeSet<String> used = new TreeSet<>();
        for (String l : w.toString().split("\\R")) { String[] p = l.trim().split("\\s+"); if (p.length >= 3 && p[0].startsWith("poc.") && p[1].equals("->")) used.add(p[2]); }
        List<String> banned = List.of("java.net.", "java.nio.file.", "java.io.File", "java.io.RandomAccess", "java.util.logging.", "java.util.prefs.", "java.sql.", "java.net.http.", "java.awt.Desktop",
                "java.awt.datatransfer.", "java.lang.Runtime", "java.lang.Process", "burp.api.montoya.http.Http", "burp.api.montoya.persistence.", "burp.api.montoya.collaborator.", "burp.api.montoya.ai.",
                "burp.api.montoya.scanner.", "burp.api.montoya.sitemap.", "burp.api.montoya.proxy.", "burp.api.montoya.websocket.");
        TreeSet<String> bad = new TreeSet<>();
        for (String c : used) for (String b : banned) if (b.endsWith(".") ? c.startsWith(b) : c.equals(b)) bad.add(c);
        result(used.size() > 50 && bad.isEmpty(), bad.isEmpty() ? "uses no network, file, storage, logging, clipboard or process classes, in Java or in Burp's API" : "not allowed: " + bad);
        result(!used.contains("java.io.PrintStream"), "does not print to the console");

        int n = 0;
        TreeSet<String> changed = new TreeSet<>();
        for (String l : Files.readAllLines(Path.of("core-rev2.sha256"))) {
            String[] p = l.split("  ", 2);
            Path f = Path.of(a[1], p[1]);
            n++;
            if (!Files.exists(f) || !HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(f))).equals(p[0])) changed.add(p[1]);
        }
        result(n == 30 && changed.isEmpty(), changed.isEmpty() ? "all " + n + " files of the reviewed core are unchanged" : "changed core files: " + changed);
        System.exit(failed ? 1 : 0);
    }
}
