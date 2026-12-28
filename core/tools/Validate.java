import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.spi.ToolProvider;
import java.util.stream.Stream;

/**
 * Offline validation. Run from the project folder: java tools/Validate.java [test|mutation|all]
 * Needs only a JDK, 17 or later. Works the same on Windows, macOS and Linux.
 */
public final class Validate {
    /** A deliberate bug: replace text that occurs exactly once, then require a named test to fail. */
    record Mutation(String id, String what, String file, String from, String to, String mustFail) {}

    static final List<Mutation> MUTATIONS = List.of(
        // The eight bugs from the first review.
        new Mutation("M1", "body starts one byte late", "RequestBytes.java",
            "Arrays.copyOfRange(raw, end + 4, raw.length)", "Arrays.copyOfRange(raw, Math.min(end + 5, raw.length), raw.length)", "every byte value"),
        new Mutation("M2", "time limit off by one", "Verifier.java", "t < now - tolerance", "t <= now - tolerance", "tolerance edges"),
        new Mutation("M3", "only the first signature is tried", "Verifier.java",
            "for (byte[] c : p.candidates)", "for (byte[] c : p.candidates.subList(0, 1))", "STRIPE "),
        new Mutation("M4", "Slack timestamp left out", "Verifier.java", "(\"v0:\" + ts + \":\")", "(\"v0:\")", "Slack documentation example"),
        new Mutation("M5", "webhook-id left out", "Verifier.java", "prefix.writeBytes(id.getBytes(ISO_8859_1));", "", "Standard Webhooks library example"),
        new Mutation("M6", "secret put in an error message", "Verifier.java",
            "\"The secret is not valid Base64 after the optional whsec_ prefix.\"", "new String(secret.copy())", "no report repeats the secret"),
        new Mutation("M7", "every mismatch blamed on the secret", "Verifier.java",
            "evidence.isEmpty() ? UNEXPLAINED", "evidence.isEmpty() ? \"The secret is wrong.\"", "same neutral text"),
        new Mutation("M8", "cause claimed without proof", "Verifier.java",
            "if (matches(p, key, body, new byte[] {'\\n'}))", "if (true)", "no cause claimed"),
        // Added with this revision.
        new Mutation("M9", "Shopify rule checks only the first character", "Verifier.java",
            "JsonObjectCheck.isObject(req.bodyInternal())", "(req.bodyInternal().length > 0 && req.bodyInternal()[0] == '{')", "starting with '{' is not enough"),
        new Mutation("M10", "text after the JSON object is ignored", "JsonObjectCheck.java",
            "if (depth == 0) return i == b.length;", "if (depth == 0) return true;", "bodies judged by Shopify's library"),
        new Mutation("M11", "secret not overwritten on close", "Secret.java",
            "Arrays.fill(utf8, (byte) 0);\n        closed = true;", "closed = true;", "caller's array is wiped"),
        new Mutation("M12", "non-canonical signature text accepted", "Verifier.java",
            "Base64.getEncoder().encodeToString(b).equals(s) ? b : null", "b", "non-canonical Base64"));

    static final Path BUILD = Path.of("build"), SRC = Path.of("src/poc/webhooksig");
    static boolean failed;

    public static void main(String[] args) throws Exception {
        String mode = args.length == 0 ? "all" : args[0];
        if (!List.of("test", "mutation", "all").contains(mode)) { System.out.println("Usage: java tools/Validate.java [test|mutation|all]"); System.exit(2); }
        if (!Files.isDirectory(SRC)) { System.out.println("Run this from the project folder."); System.exit(2); }
        System.out.println("Java " + Runtime.version().feature());
        delete(BUILD);

        step("Fixture checksums");
        for (String l : Files.readAllLines(Path.of("fixtures/SHA256SUMS"))) {
            String[] p = l.split("  ", 2);
            byte[] h = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(Path.of("fixtures", p[1])));
            result(HexFormat.of().formatHex(h).equals(p[0]), p[1]);
        }

        step("Build for Java 17, with all warnings treated as errors");
        Path base = BUILD.resolve("base");
        String error = compile(Path.of("src"), base);
        result(error == null, error == null ? "compiled" : error);
        if (error != null) finish();

        step("Dependencies of the verifier");
        dependencies(base.resolve("main"));

        List<String> out = runTests(base);
        if (mode.equals("mutation")) result(failures(out).isEmpty() && passed(out), "unchanged code passes its tests");
        else {
            step("Tests");
            out.forEach(System.out::println);
            if (!passed(out)) failed = true;
            step("Secret in memory");
            int[] open = heap(base, "open"), closed = heap(base, "closed"), collected = heap(base, "collected");
            result(open[0] > 0, "control: the search finds the secret while it is open");
            result(closed[0] == 0 && collected[0] == 0, "no plain copy left on the heap after close, even before garbage collection");
            System.out.println("  info  masked key copies inside Java's HMAC code: " + (closed[1] > 0 ? "present" : "none")
                    + " after close, " + (collected[1] > 0 ? "present" : "none") + " after garbage collection");
        }
        if (!mode.equals("test")) {
            step("Mutation tests: each deliberate bug must be caught by its intended test");
            for (Mutation m : MUTATIONS) mutate(m);
        }
        finish();
    }

    static void mutate(Mutation m) throws Exception {
        Path dir = BUILD.resolve("mutants").resolve(m.id), src = dir.resolve("src");
        copy(Path.of("src"), src);
        Path file = src.resolve("poc/webhooksig").resolve(m.file);
        String text = Files.readString(file).replace("\r\n", "\n");
        int at = text.indexOf(m.from);
        if (at < 0 || text.indexOf(m.from, at + 1) >= 0) { result(false, m.id + " could not be applied exactly once"); return; }
        Files.writeString(file, text.substring(0, at) + m.to + text.substring(at + m.from.length()));
        String error = compile(src, dir);
        if (error != null) { result(false, m.id + " does not compile, so it proves nothing: " + error); return; }
        List<String> out = runTests(dir), bad = failures(out);
        boolean intended = bad.stream().anyMatch(l -> l.contains(m.mustFail));
        result(intended, String.format("%-3s %s: %s (%d of %d tests failed)", m.id, m.what, intended ? "caught" : "NOT CAUGHT",
                bad.size(), out.stream().filter(l -> l.startsWith("  ok ") || l.startsWith("  FAIL")).count()));
    }

    static List<String> failures(List<String> out) { return out.stream().filter(l -> l.startsWith("  FAIL")).toList(); }
    static boolean passed(List<String> out) { return !out.isEmpty() && out.get(out.size() - 1).endsWith(" passed, 0 failed"); }

    /** The verifier may use only these packages: nothing for files, network, logging, UI or processes. */
    static void dependencies(Path classes) {
        Set<String> allowed = Set.of("java.lang", "java.lang.invoke", "java.lang.runtime", "java.nio", "java.nio.charset",
                "java.security", "java.util", "java.util.regex", "javax.crypto", "poc.webhooksig");
        Set<String> io = Set.of("java.io.ByteArrayOutputStream", "java.io.NotSerializableException", "java.io.ObjectOutputStream", "java.io.IOException");
        StringWriter w = new StringWriter();
        ToolProvider.findFirst("jdeps").orElseThrow().run(new PrintWriter(w), new PrintWriter(w), "-v", classes.toString());
        TreeSet<String> bad = new TreeSet<>();
        int seen = 0;
        for (String l : w.toString().split("\\R")) {
            String[] p = l.trim().split("\\s+");
            if (p.length < 3 || !p[1].equals("->") || !p[0].startsWith("poc.")) continue;
            seen++;
            String c = p[2], pkg = c.contains(".") ? c.substring(0, c.lastIndexOf('.')) : c;
            if (!allowed.contains(pkg) && !io.contains(c) || c.matches("java\\.lang\\.(Runtime|Process|ProcessBuilder|System)")) bad.add(c);
        }
        result(seen > 50 && bad.isEmpty(), bad.isEmpty() ? "JDK only; no file, network, logging, console or process classes" : "not allowed: " + bad);
    }

    static String compile(Path src, Path out) throws IOException {
        String e = javac(src, out.resolve("main"), "-Xlint:all", "-Werror");
        return e != null ? e : javac(Path.of("test"), out.resolve("test"), "-cp", out.resolve("main").toString());
    }

    static String javac(Path from, Path to, String... options) throws IOException {
        Files.createDirectories(to);
        List<String> a = new ArrayList<>(List.of("--release", "17", "-encoding", "UTF-8", "-d", to.toString()));
        a.addAll(List.of(options));
        try (Stream<Path> s = Files.walk(from)) { s.map(Path::toString).filter(p -> p.endsWith(".java")).sorted().forEach(a::add); }
        StringWriter w = new StringWriter();
        int code = ToolProvider.findFirst("javac").orElseThrow().run(new PrintWriter(w), new PrintWriter(w), a.toArray(String[]::new));
        return code == 0 ? null : w.toString();
    }

    static List<String> runTests(Path out) throws Exception {
        return java("-cp", out.resolve("main") + System.getProperty("path.separator") + out.resolve("test"), "poc.webhooksig.Tests", "fixtures");
    }

    static List<String> java(String... args) throws Exception {
        List<String> cmd = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString()));
        cmd.addAll(List.of(args));
        ProcessBuilder b = new ProcessBuilder(cmd).redirectErrorStream(true);
        b.environment().keySet().removeAll(List.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"));
        Process p = b.start();
        List<String> lines = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).lines().toList();
        p.waitFor();
        return lines;
    }

    static int[] heap(Path base, String state) throws Exception {
        List<String> l = java("-cp", base.resolve("main").toString(), "tools/HeapCheck.java", state);
        String[] n = l.isEmpty() ? new String[0] : l.get(l.size() - 1).split(" ");
        if (n.length != 2 || !n[0].matches("\\d+") || !n[1].matches("\\d+")) { result(false, "memory check did not run: " + l); return new int[] {1, 1}; }
        return new int[] {Integer.parseInt(n[0]), Integer.parseInt(n[1])};
    }

    static void copy(Path from, Path to) throws IOException {
        try (Stream<Path> s = Files.walk(from)) {
            for (Path p : s.toList()) {
                Path t = to.resolve(from.relativize(p).toString());
                if (Files.isDirectory(p)) Files.createDirectories(t); else Files.copy(p, t);
            }
        }
    }

    static void delete(Path p) throws IOException {
        if (!Files.exists(p)) return;
        try (Stream<Path> s = Files.walk(p)) { for (Path x : s.sorted(Comparator.reverseOrder()).toList()) Files.delete(x); }
    }

    static void step(String s) { System.out.println("\n== " + s); }
    static void result(boolean ok, String s) { if (!ok) failed = true; System.out.println((ok ? "  ok    " : "  FAIL  ") + s); }
    static void finish() { System.out.println("\nRESULT: " + (failed ? "FAILED" : "PASSED")); System.exit(failed ? 1 : 0); }
}
