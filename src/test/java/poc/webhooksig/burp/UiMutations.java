package poc.webhooksig.burp;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.spi.ToolProvider;
import java.util.stream.Stream;

/** Adds one deliberate bug at a time to a copy of the UI and requires the intended test to fail. */
public final class UiMutations {
    record M(String id, String what, String file, String from, String to, String mustFail) {}

    static final List<M> ALL = List.of(
        new M("U1", "Slack timestamp not highlighted", "SignedMap", "m.value(\"timestamp\", m.header(\"X-Slack-Request-Timestamp\"));", "m.parts.add(new Part(\"timestamp\", null, -1, -1));", "displayed parts"),
        new M("U2", "Host header marked as signed", "SignedMap", "case SHOPIFY -> m.signature(", "case SHOPIFY -> { m.value(\"host\", m.header(\"Host\")); m.signature(", "Shopify: changing any one byte"),
        new M("U3", "highlight shifted by one character", "RequestText", "marks.add(new Mark(from, out.length(), s.kind()));", "marks.add(new Mark(from + 1, out.length(), s.kind()));", "highlight positions"),
        new M("U4", "an older check may overwrite a newer one", "SignatureEditor", "if (id == latest && !disposed)", "if (true)", "slow older check"),
        new M("U5", "checks run on the interface thread", "Worker", "pool.execute(task);", "task.run();", "stays responsive"),
        new M("U6", "secrets kept after unload", "WebhookSignatureExtension", "snapshot().forEach(SignatureEditor::dispose);", "", "tab removed, threads stopped"),
        new M("U7", "threads kept after unload", "Worker", "pool.shutdownNow();", "", "tab removed, threads stopped"),
        new M("U8", "old signature shown as recent", "Wording", "case TOO_OLD -> new Line(Tone.WARN, \"Too old\"", "case TOO_OLD -> new Line(Tone.GOOD, \"Recent\"", "valid but old"),
        new M("U9", "direction-changing characters shown raw", "RequestText", " || Character.getType(c) == Character.FORMAT", "", "HTML, control and direction"),
        new M("U10", "typed secret left in the field", "SecretField", "if (getDocument() instanceof Text t) t.overwrite();", "", "typed secret is wiped"),
        new M("U11", "background errors swallowed", "Worker", "log.logToError(\"Webhook Signature Inspector: \" + t.getClass().getSimpleName(), t);", "", "background errors are logged"));

    public static void main(String[] a) throws Exception {
        boolean failed = false;
        String launcher = Path.of(System.getProperty("java.home"), "bin", "java").toString(), sep = java.io.File.pathSeparator;
        for (M m : ALL) {
            Path work = Files.createTempDirectory("uimutation"), out = Files.createDirectory(work.resolve("out"));
            List<String> args = new ArrayList<>(List.of("--release", "17", "-encoding", "UTF-8", "-nowarn", "-cp", a[0], "-d", out.toString()));
            for (Path root : List.of(Path.of("core/src"), Path.of("src/main/java"), Path.of("src/test/java"))) try (Stream<Path> s = Files.walk(root)) {
                for (Path p : s.filter(x -> x.toString().endsWith(".java")).toList()) {
                    String text = Files.readString(p).replace("\r\n", "\n");
                    if (p.getFileName().toString().equals(m.file + ".java")) {
                        if (text.split(java.util.regex.Pattern.quote(m.from), -1).length != 2) throw new IllegalStateException(m.id + " cannot be applied exactly once");
                        text = text.replace(m.from, m.to);
                        if (m.id.equals("U2")) text = text.replace("m.header(\"X-Shopify-Hmac-Sha256\"));", "m.header(\"X-Shopify-Hmac-Sha256\")); }");
                    }
                    Path to = work.resolve("src").resolve(p.toString());
                    Files.createDirectories(to.getParent());
                    Files.writeString(to, text);
                    args.add(to.toString());
                }
            }
            StringWriter w = new StringWriter();
            boolean caught = false;
            String detail;
            if (ToolProvider.findFirst("javac").orElseThrow().run(new PrintWriter(w), new PrintWriter(w), args.toArray(String[]::new)) != 0) detail = "does not compile: " + w;
            else {
                Process p = new ProcessBuilder(launcher, "-Djava.awt.headless=true", "-cp", out + sep + a[0], "poc.webhooksig.burp.UiTests", "core/fixtures").redirectErrorStream(true).start();
                Thread limit = new Thread(() -> { try { if (!p.waitFor(90, java.util.concurrent.TimeUnit.SECONDS)) p.destroyForcibly(); } catch (InterruptedException e) { p.destroyForcibly(); } });
                limit.setDaemon(true);
                limit.start();
                List<String> bad = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).lines().filter(l -> l.startsWith("  FAIL")).toList();
                caught = bad.stream().anyMatch(l -> l.contains(m.mustFail));
                detail = caught ? "caught" : "NOT CAUGHT " + bad;
            }
            System.out.printf("  %s %-3s %s: %s%n", caught ? "ok   " : "FAIL ", m.id, m.what, detail);
            failed |= !caught;
            try (Stream<Path> s = Files.walk(work)) { for (Path p : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(p); }
        }
        System.exit(failed ? 1 : 0);
    }
}
