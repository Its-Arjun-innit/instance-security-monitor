package monitor.detector;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
public class DetectorApplication {
    public static void main(String[] args) {
        SpringApplication.run(DetectorApplication.class, args);
    }

    /** Tests call the detector directly instead of racing the timer. */
    @Configuration
    @EnableScheduling
    @Profile("!test")
    static class Scheduling {}
}
