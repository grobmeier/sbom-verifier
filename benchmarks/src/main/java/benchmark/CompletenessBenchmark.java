/*
 * Copyright © 2026 Christian Grobmeier
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package benchmark;

import de.grobmeier.sbom.verifier.jjson.JjsonCompletenessReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.infra.Blackhole;

@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public class CompletenessBenchmark {
    @Param({"verifier", "corpus"})
    public String workload;

    private final JjsonCompletenessReader reader = new JjsonCompletenessReader();
    private List<CompletenessPilot.Sample> samples;

    @Setup
    public void load() throws Exception {
        samples = CompletenessPilot.load(Path.of(System.getProperty("pilot.repository")),
                Path.of(System.getProperty("pilot.manifest")), Path.of(System.getProperty("pilot.resolved")));
        if ("verifier".equals(workload)) {
            samples = samples.stream().filter(CompletenessPilot.Sample::verifierRelease).toList();
        }
    }

    @Benchmark
    public void generatedJjson(Blackhole results) throws Exception {
        for (var sample : samples) {
            var bom = reader.read(sample.artifact()).orElseThrow();
            sample.rule().execute(bom);
            results.consume(bom);
        }
    }

    @Benchmark
    public void streamingJackson(Blackhole results) throws Exception {
        for (var sample : samples) {
            var projection = JacksonProjection.read(Files.readAllBytes(sample.source()));
            var bom = CompletenessPilot.projected(projection, sample.artifact());
            sample.rule().execute(bom);
            results.consume(bom);
        }
    }

    @Benchmark
    public void currentCycloneDx(Blackhole results) throws Exception {
        for (var sample : samples) {
            var bom = CompletenessPilot.current(sample.artifact());
            sample.rule().execute(bom);
            results.consume(bom);
        }
    }
}
