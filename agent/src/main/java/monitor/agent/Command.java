package monitor.agent;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.Charset;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

record Command(int exitCode, String output, String errors) {

    static Command run(Charset charset, String... command) throws IOException {
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.environment().put("LC_ALL", "C");  // untranslated output on Linux
        Process process = builder.start();
        process.getOutputStream().close();
        CompletableFuture.delayedExecutor(30, TimeUnit.SECONDS).execute(process::destroyForcibly);
        // Read both streams at once: a full pipe on one would otherwise block the program.
        var errors = CompletableFuture.supplyAsync(() -> read(process.getErrorStream(), charset));
        String output = read(process.getInputStream(), charset);
        return new Command(process.onExit().join().exitValue(), output, errors.join().strip());
    }

    String outputOrFail() throws IOException {
        if (exitCode != 0) {
            throw new IOException(errors.isEmpty() ? "exit code " + exitCode : errors);
        }
        return output;
    }

    private static String read(InputStream stream, Charset charset) {
        try (stream) {
            return new String(stream.readAllBytes(), charset);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
