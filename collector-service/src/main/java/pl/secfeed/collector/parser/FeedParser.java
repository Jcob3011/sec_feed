package pl.secfeed.collector.parser;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import pl.secfeed.collector.dto.CollectorDtos.FeedSource;
import pl.secfeed.collector.dto.CollectorDtos.VulnerabilityEvent;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class FeedParser {

    private static final Pattern CVE_PATTERN = Pattern.compile("CVE-\\d{4}-\\d{4,7}", Pattern.CASE_INSENSITIVE);
    private static final int MAX_ITEMS_PER_SOURCE = 8;
    private final ObjectMapper objectMapper;

    public FeedParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public List<VulnerabilityEvent> parse(FeedSource source, String rawBody) throws Exception {
        if ("CISA_KEV_JSON".equalsIgnoreCase(source.format())) {
            return parseCisaKevJson(source, rawBody);
        }
        return parseRssOrAtom(source, rawBody);
    }

    public List<VulnerabilityEvent> parseCisaKevJson(FeedSource source, String rawBody) throws Exception {
        JsonNode root = objectMapper.readTree(rawBody);
        JsonNode vulns = root.path("vulnerabilities");
        List<VulnerabilityEvent> events = new ArrayList<>();
        if (!vulns.isArray()) {
            return events;
        }

        List<JsonNode> nodes = new ArrayList<>();
        vulns.forEach(nodes::add);
        nodes.sort((a, b) -> b.path("dateAdded").asText("").compareTo(a.path("dateAdded").asText("")));

        int limit = Math.min(MAX_ITEMS_PER_SOURCE, nodes.size());
        for (int i = 0; i < limit; i++) {
            JsonNode n = nodes.get(i);
            String cveId = n.path("cveID").asText("").trim();
            String vendor = n.path("vendorProject").asText(source.defaultVendor()).trim();
            String product = n.path("product").asText("").trim();
            String name = n.path("vulnerabilityName").asText("Known Exploited Vulnerability").trim();
            String desc = n.path("shortDescription").asText("").trim();
            String dateAdded = n.path("dateAdded").asText("");

            Instant publishedAt = parseLocalDate(dateAdded);
            String title = cveId.isBlank() ? name : (cveId + ": " + name);
            String tags = buildTags(source.defaultTags(), vendor, product, "kev,actively-exploited");
            String url = cveId.isBlank()
                    ? "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                    : "https://nvd.nist.gov/vuln/detail/" + cveId;

            events.add(new VulnerabilityEvent(
                    cveId.isBlank() ? hashId(source.id(), title) : cveId,
                    cveId.isBlank() ? null : cveId,
                    title,
                    desc,
                    source.id(),
                    vendor,
                    "CRITICAL",
                    9.0,
                    tags,
                    url,
                    publishedAt
            ));
        }
        return events;
    }

    public List<VulnerabilityEvent> parseRssOrAtom(FeedSource source, String rawXml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);

        Document doc = factory.newDocumentBuilder()
                .parse(new ByteArrayInputStream(rawXml.trim().getBytes(StandardCharsets.UTF_8)));

        NodeList items = doc.getElementsByTagName("item");
        boolean isAtom = false;
        if (items.getLength() == 0) {
            items = doc.getElementsByTagName("entry");
            isAtom = true;
        }

        List<VulnerabilityEvent> events = new ArrayList<>();
        int limit = Math.min(MAX_ITEMS_PER_SOURCE, items.getLength());
        for (int i = 0; i < limit; i++) {
            Element el = (Element) items.item(i);
            String title = stripHtml(getTagText(el, "title"));
            if (title.isBlank()) continue;

            String description = stripHtml(getTagText(el, isAtom ? "summary" : "description"));
            if (description.isBlank() && isAtom) {
                description = stripHtml(getTagText(el, "content"));
            }
            if (description.length() > 1200) {
                description = description.substring(0, 1200) + "...";
            }

            String link = isAtom ? getAtomLink(el) : getTagText(el, "link");
            String pubDateRaw = getTagText(el, isAtom ? "updated" : "pubDate");
            Instant publishedAt = parseRssDate(pubDateRaw);

            String combinedText = title + " " + description;
            String cveId = extractCve(combinedText);
            String severity = inferSeverity(combinedText);
            Double cvss = switch (severity) {
                case "CRITICAL" -> 9.2;
                case "HIGH" -> 7.8;
                case "MEDIUM" -> 5.6;
                default -> 3.5;
            };
            String externalId = cveId != null ? (source.id() + "-" + cveId) : hashId(source.id(), link.isBlank() ? title : link);

            events.add(new VulnerabilityEvent(
                    externalId,
                    cveId,
                    title,
                    description,
                    source.id(),
                    source.defaultVendor(),
                    severity,
                    cvss,
                    source.defaultTags(),
                    link,
                    publishedAt
            ));
        }
        return events;
    }

    public String extractCve(String text) {
        if (text == null) return null;
        Matcher m = CVE_PATTERN.matcher(text);
        return m.find() ? m.group().toUpperCase() : null;
    }

    public String inferSeverity(String text) {
        String lower = text == null ? "" : text.toLowerCase();
        if (lower.contains("critical") || lower.contains("krytyczn") || lower.contains("zero-day")
                || lower.contains("0-day") || lower.contains("rce") || lower.contains("remote code execution")) {
            return "CRITICAL";
        }
        if (lower.contains("high") || lower.contains("wysok") || lower.contains("exploit")
                || lower.contains("vulnerability") || lower.contains("podatnoś") || lower.contains("luka")
                || lower.contains("cve-")) {
            return "HIGH";
        }
        if (lower.contains("phishing") || lower.contains("malware") || lower.contains("ransomware")
                || lower.contains("oszust") || lower.contains("ostrzeż")) {
            return "MEDIUM";
        }
        return "LOW";
    }

    private String getTagText(Element parent, String tag) {
        NodeList list = parent.getElementsByTagName(tag);
        if (list.getLength() == 0 || list.item(0) == null) return "";
        return list.item(0).getTextContent().trim();
    }

    private String getAtomLink(Element parent) {
        NodeList links = parent.getElementsByTagName("link");
        if (links.getLength() > 0 && links.item(0) instanceof Element linkEl) {
            String href = linkEl.getAttribute("href");
            if (href != null && !href.isBlank()) return href.trim();
            return linkEl.getTextContent().trim();
        }
        return "";
    }

    private String stripHtml(String input) {
        if (input == null) return "";
        return input.replaceAll("<[^>]*>", " ").replaceAll("\\s+", " ").trim();
    }

    private Instant parseLocalDate(String dateStr) {
        try {
            return LocalDate.parse(dateStr.trim()).atStartOfDay().toInstant(ZoneOffset.UTC);
        } catch (Exception ex) {
            return Instant.now();
        }
    }

    private Instant parseRssDate(String dateStr) {
        if (dateStr == null || dateStr.isBlank()) return Instant.now();
        try {
            return ZonedDateTime.parse(dateStr.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant();
        } catch (Exception ignored) {
        }
        try {
            return Instant.parse(dateStr.trim());
        } catch (Exception ignored) {
        }
        return Instant.now();
    }

    private String hashId(String sourceId, String key) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((sourceId + ":" + key).getBytes(StandardCharsets.UTF_8));
            return sourceId + "-" + HexFormat.of().formatHex(digest).substring(0, 12);
        } catch (Exception ex) {
            return sourceId + "-" + Math.abs(key.hashCode());
        }
    }

    private String buildTags(String... parts) {
        List<String> list = new ArrayList<>();
        for (String p : parts) {
            if (p != null && !p.isBlank()) {
                list.add(p.toLowerCase().replace(" ", "-"));
            }
        }
        return String.join(",", list);
    }
}
