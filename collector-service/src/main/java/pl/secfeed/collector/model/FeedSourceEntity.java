package pl.secfeed.collector.model;

import jakarta.persistence.*;

@Entity
@Table(name = "feed_sources")
public class FeedSourceEntity {

    @Id
    @Column(length = 64)
    private String id;

    @Column(nullable = false)
    private String name;

    @Column(nullable = false, length = 1024)
    private String url;

    @Column(nullable = false, length = 32)
    private String format = "RSS";

    @Column(length = 128)
    private String defaultVendor;

    @Column(length = 256)
    private String defaultTags;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(nullable = false)
    private boolean builtIn = false;

    public FeedSourceEntity() {
    }

    public FeedSourceEntity(String id, String name, String url, String format,
                            String defaultVendor, String defaultTags, boolean enabled, boolean builtIn) {
        this.id = id;
        this.name = name;
        this.url = url;
        this.format = format;
        this.defaultVendor = defaultVendor;
        this.defaultTags = defaultTags;
        this.enabled = enabled;
        this.builtIn = builtIn;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }
    public String getFormat() { return format; }
    public void setFormat(String format) { this.format = format; }
    public String getDefaultVendor() { return defaultVendor; }
    public void setDefaultVendor(String defaultVendor) { this.defaultVendor = defaultVendor; }
    public String getDefaultTags() { return defaultTags; }
    public void setDefaultTags(String defaultTags) { this.defaultTags = defaultTags; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isBuiltIn() { return builtIn; }
    public void setBuiltIn(boolean builtIn) { this.builtIn = builtIn; }
}
