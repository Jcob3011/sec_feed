package pl.secfeed.collector.parser;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import pl.secfeed.collector.dto.CollectorDtos.FeedSource;
import pl.secfeed.collector.dto.CollectorDtos.VulnerabilityEvent;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FeedParserTest {

    private final FeedParser parser = new FeedParser(new ObjectMapper());

    @Test
    void shouldParseRssFeedAndExtractCveAndSeverity() throws Exception {
        FeedSource source = new FeedSource("CERT_PL", "CERT Polska", "https://cert.pl/rss.xml",
                "RSS", "CERT Polska", "cert.pl", true);
        String xml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <rss version="2.0">
                  <channel>
                    <title>CERT Polska</title>
                    <item>
                      <title>Krytyczna luka RCE CVE-2026-4411 w oprogramowaniu sieciowym</title>
                      <link>https://cert.pl/posts/2026/01/rce</link>
                      <description>Szczegoly podatnosci CVE-2026-4411.</description>
                    </item>
                  </channel>
                </rss>
                """;

        List<VulnerabilityEvent> events = parser.parse(source, xml);
        assertEquals(1, events.size());
        assertEquals("CVE-2026-4411", events.get(0).cveId());
        assertEquals("CRITICAL", events.get(0).severity());
        assertEquals("CERT_PL", events.get(0).source());
    }

    @Test
    void shouldParseCisaKevJson() throws Exception {
        FeedSource source = new FeedSource("CISA_KEV", "CISA KEV", "https://cisa.gov/kev.json",
                "CISA_KEV_JSON", "CISA", "cisa", true);
        String json = """
                {
                  "vulnerabilities": [
                    {
                      "cveID": "CVE-2025-9999",
                      "vendorProject": "Apache",
                      "product": "HTTP Server",
                      "vulnerabilityName": "Apache RCE",
                      "shortDescription": "Actively exploited RCE.",
                      "dateAdded": "2026-01-15"
                    }
                  ]
                }
                """;

        List<VulnerabilityEvent> events = parser.parse(source, json);
        assertEquals(1, events.size());
        assertEquals("CVE-2025-9999", events.get(0).cveId());
        assertEquals("Apache", events.get(0).vendor());
        assertEquals("CRITICAL", events.get(0).severity());
    }
}
