package poc.webhooksig.burp;

import burp.api.montoya.logging.Logging;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** At most two background threads. They stop when idle and on unload. */
final class Worker {
    static final String THREAD_NAME = "webhook-signature-inspector-";
    private final Logging log;
    private final AtomicInteger count = new AtomicInteger();
    private final ThreadPoolExecutor pool;

    Worker(Logging log) {
        this.log = log;
        pool = new ThreadPoolExecutor(2, 2, 20, TimeUnit.SECONDS, new LinkedBlockingQueue<>(), r -> {
            Thread t = new Thread(r, THREAD_NAME + count.incrementAndGet());
            t.setDaemon(true);
            return t;
        }, new ThreadPoolExecutor.DiscardPolicy()); // after shutdown, new work is ignored
        pool.allowCoreThreadTimeOut(true);
    }

    Future<?> submit(Runnable work) {
        FutureTask<Void> task = new FutureTask<>(work, null) {
            @Override protected void done() { if (isCancelled()) pool.remove(this); }
        };
        pool.execute(task);
        return task;
    }

    /** Burp does not report background errors by itself. Messages never contain request data or secrets. */
    void report(Throwable t) { log.logToError("Webhook Signature Inspector: " + t.getClass().getSimpleName(), t); }

    void stop() {
        pool.shutdownNow();
        try {
            if (!pool.awaitTermination(2, TimeUnit.SECONDS)) log.logToError("Webhook Signature Inspector: a check was still finishing at unload.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
