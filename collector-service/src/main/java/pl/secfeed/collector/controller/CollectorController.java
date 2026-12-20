package pl.secfeed.collector.controller;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import pl.secfeed.collector.dto.CollectorDtos.*;
import pl.secfeed.collector.service.CollectorOrchestratorService;

import java.util.List;

@RestController
@RequestMapping("/api/v1/collector")
public class CollectorController {

    private final CollectorOrchestratorService orchestratorService;

    public CollectorController(CollectorOrchestratorService orchestratorService) {
        this.orchestratorService = orchestratorService;
    }

    @GetMapping("/sources")
    public ResponseEntity<List<SourceStatus>> getSources() {
        return ResponseEntity.ok(orchestratorService.getSourcesStatus());
    }

    @PostMapping("/sources")
    public ResponseEntity<SourceStatus> addSource(@Valid @RequestBody CreateSourceRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(orchestratorService.addSource(request));
    }

    @PatchMapping("/sources/{id}/toggle")
    public ResponseEntity<SourceStatus> toggleSource(@PathVariable String id) {
        return ResponseEntity.ok(orchestratorService.toggleSource(id));
    }

    @DeleteMapping("/sources/{id}")
    public ResponseEntity<Void> deleteSource(@PathVariable String id) {
        orchestratorService.deleteSource(id);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/status")
    public ResponseEntity<CircuitBreakerStatusResponse> getStatus() {
        return ResponseEntity.ok(orchestratorService.getCircuitBreakerStatus());
    }

    @PostMapping("/sync")
    public ResponseEntity<SyncSummary> triggerSync(@RequestParam(required = false) String source) {
        return ResponseEntity.ok(orchestratorService.syncSources(source));
    }

    @PostMapping("/simulate")
    public ResponseEntity<VulnerabilityEvent> simulate(@RequestBody(required = false) SimulateRequest request) {
        return ResponseEntity.ok(orchestratorService.simulateDiscovery(request));
    }

    @PostMapping("/test-failure")
    public ResponseEntity<CircuitBreakerStatusResponse> testCircuitBreakerFailure() {
        return ResponseEntity.ok(orchestratorService.triggerFailureDemo());
    }
}
