// Registrar is managed outside of DNSControl, so use the built-in no-op registrar.
var REG_NONE = NewRegistrar("none");
// DNS records are hosted at deSEC.
var DSP_DESEC = NewDnsProvider("desec");

// deSEC reports its own nameservers (ns1.desec.io / ns2.desec.org), and
// DnsProvider(DSP_DESEC) without an nsCount already turns them into the apex NS
// records. Declaring them again with NAMESERVER() would append a second copy:
// deSEC stores NS as one RRset, so the duplicate targets make it reject the
// whole bulk request ("Duplicate: records must be semantically unique").
//
// So only pin the TTL here. AddNSRecords() defaults to 300 (it ignores
// DefaultTTL) which deSEC raises to the zone minimum, producing endless NS
// churn; 3600 matches what deSEC already serves, so the RRset stays untouched.
var DESEC_NS_TTL = NAMESERVER_TTL("3600");

// ---------------------------------------------------------------------------
// Shared building blocks
// ---------------------------------------------------------------------------

// GitHub Pages apex addresses.
var GITHUB_PAGES = [
    A("@", "185.199.108.153"),
    A("@", "185.199.109.153"),
    A("@", "185.199.110.153"),
    A("@", "185.199.111.153"),
    AAAA("@", "2606:50c0:8000::153"),
    AAAA("@", "2606:50c0:8001::153"),
    AAAA("@", "2606:50c0:8002::153"),
    AAAA("@", "2606:50c0:8003::153")
];

// Mail at SimpleLogin. verification is the sl-verification token, if the
// domain has one.
function SIMPLELOGIN(verification) {
    var records = [
        MX("@", 10, "mx1.simplelogin.co."),
        MX("@", 20, "mx2.simplelogin.co."),
        CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
        CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
        CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),
        TXT("@", "v=spf1 include:simplelogin.co ~all"),
        TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s")
    ];
    if (verification) {
        records.push(TXT("@", "sl-verification=" + verification));
    }
    return records;
}

// Lighthouse web host, shared by all lighthouse-* zones.
var LIGHTHOUSE_WEB = [
    A("@", "103.241.50.181"),
    AAAA("@", "2a0a:51c1:0:29::181"),
    A("www", "103.241.50.181"),
    AAAA("www", "2a0a:51c1:0:29::181")
];

// Mail at Microsoft 365 (Exchange Online) plus device enrollment.
//   domain:     zone name, used for the DMARC report address
//   tenant:     Exchange host prefix, e.g. "lighthousekirche-de02e"
//   dkimDomain: DKIM target domain shown in Defender
//   msVerify:   MS=ms... verification token, if the domain has one
function M365(domain, tenant, dkimDomain, msVerify) {
    var records = [
        MX("@", 0, tenant + ".mail.protection.outlook.com."),
        TXT("@", "v=spf1 include:spf.protection.outlook.com -all"),
        TXT("_dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@" + domain + "; adkim=s; aspf=s"),
        CNAME("autodiscover", "autodiscover.outlook.com."),
        CNAME("selector1._domainkey", "selector1-" + tenant + "._domainkey." + dkimDomain + "."),
        CNAME("selector2._domainkey", "selector2-" + tenant + "._domainkey." + dkimDomain + "."),
        CNAME("enterpriseenrollment", "enterpriseenrollment-s.manage.microsoft.com."),
        CNAME("enterpriseregistration", "enterpriseregistration.windows.net.")
    ];
    if (msVerify) {
        records.push(TXT("@", "MS=" + msVerify));
    }
    return records;
}

// ---------------------------------------------------------------------------
// kiefer-networks.de (mail at Google Workspace)
// ---------------------------------------------------------------------------

// Self-hosted services all run on the same host.
var KN_HOST_V4 = "2.29.138.139";
var KN_HOST_V6 = "2a01:4f9:c015:e215::1";

D("kiefer-networks.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Web (GitHub Pages)
    GITHUB_PAGES,
    CNAME("www", "kiefer-networks.github.io."),
    TXT("_github-pages-challenge-kiefer-networks", "67d73ff266432fb032ca026238885f"),

    // Self-hosted services
    A("mdm", KN_HOST_V4),     AAAA("mdm", KN_HOST_V6),
    A("docs", KN_HOST_V4),    AAAA("docs", KN_HOST_V6),
    A("photos", KN_HOST_V4),  AAAA("photos", KN_HOST_V6),
    A("webmail", KN_HOST_V4), AAAA("webmail", KN_HOST_V6),
    A("apple", KN_HOST_V4),   AAAA("apple", KN_HOST_V6),

    // Only Let's Encrypt may issue certificates (GitHub Pages and the host both use it)
    CAA("@", "issue", "letsencrypt.org"),
    CAA("@", "issuewild", ";"),

    // Mail (Google Workspace)
    MX("@", 1, "smtp.google.com."),
    TXT("@", "v=spf1 include:_spf.google.com ~all"),
    TXT("google._domainkey", "v=DKIM1;k=rsa;p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAucSdY+VJwbPocR8txSS+sH8e+XSE9xINaRlsBd1yFWXk25XprchSF6lokzYLMmx9qbCVGgzITOjLA4R2kfrlyZConJX46kKAsAuL5BzP5+P8SfNYImGPKRCkYRTz7o7aR9UkCe+ug14VOI9c3LE27NnCHyiQalk51RTmZtbfJisjDBX8Gc9mUkWVVRZZ2YfLz+QYWGVJA0Wsa9rAlqTjdrDnqe8JpS2EXO06ItZN4Iu1McdlDugVopF4pDA5v6HUMv9K1zm4yUOiK4yByqUBvAyxNNBEmoPsGlMNVTyZYAE9Qf0AI0ObJ7j40/i8N7ebPZ6sAtvvwyBZl3hSrz0AEQIDAQAB"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),

    // Domain verification
    TXT("@", "google-site-verification=6sBUsOcFkB8ZGJmqSd4j6gC04NTN5-Ymoxz-pYC88ic"),
    TXT("@", "apple-domain-verification=PLwAiO310kQfChn8")
);

// ---------------------------------------------------------------------------
// lighthouse-* (web and Microsoft 365 mail)
// ---------------------------------------------------------------------------

D("lighthouse-bayreuth.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    LIGHTHOUSE_WEB,
    M365("lighthouse-bayreuth.de", "lighthousebayreuth-de02e", "fcgbayreuth.onmicrosoft.com")
);

D("lighthouse-franken.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    LIGHTHOUSE_WEB,
    M365("lighthouse-franken.de", "lighthousefranken-de02e", "fcgbayreuth.q-v1.dkim.mail.microsoft", "ms27590614")
);

D("lighthouse-kirche.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    LIGHTHOUSE_WEB,
    M365("lighthouse-kirche.de", "lighthousekirche-de02e", "fcgbayreuth.y-v1.dkim.mail.microsoft", "ms75357718")
);

D("lighthouse-kirchen.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    LIGHTHOUSE_WEB,
    M365("lighthouse-kirchen.de", "lighthousekirchen-de02e", "fcgbayreuth.y-v1.dkim.mail.microsoft", "ms93567930")
);

D("lighthouse-kronach.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    LIGHTHOUSE_WEB,
    M365("lighthouse-kronach.de", "lighthousekronach-de02e", "fcgbayreuth.p-v1.dkim.mail.microsoft", "ms24832700"),

    // deSEC servfail challenge token
    TXT("_servfail-challenge", ".RAuOQuyZYgkyya508M5TNb79vEmA")
);

// ---------------------------------------------------------------------------
// Mail at SimpleLogin
// ---------------------------------------------------------------------------

D("mailgermania.de", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    SIMPLELOGIN()
);

D("p37.nexus", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    SIMPLELOGIN("nfecsxestfpqfprhrwvvquavpijqto")
);

D("pinlo.me", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    CNAME("*", "eu1.netbird.services."),
    SIMPLELOGIN("dsqxnqgkzdembgyvvzddslxtsjgtfp")
);

D("debgen.org", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    GITHUB_PAGES,
    CNAME("www", "maltekiefer.github.io."),

    // Only Let's Encrypt may issue certificates (GitHub Pages uses it)
    CAA("@", "issue", "letsencrypt.org"),
    CAA("@", "issuewild", ";"),

    // Mail (Google Workspace, secondary domain of kiefer-networks.de)
    MX("@", 1, "smtp.google.com."),
    TXT("@", "v=spf1 include:_spf.google.com ~all"),
    TXT("google._domainkey", "v=DKIM1;k=rsa;p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA25+dO3OgTeVLJjwLygui/fYfxTIZ5ZjivAyFtes/KWrE+NCTTJSD6lkBMuzjh2XayLNnuwvn7Stme+XEdxJSXm0vlKJv8EWl3Lc3gjmtcTnMCTFQlPk7PAOtOHGnmwEpCPUS1qEeDDfNe1Rm+U2zUOVQxBDr95ahGCGVtwqgczulc81uY4A42zIN4ViCrh1GsriLtJtFDlTL3dDsjyeEtIPmEmowdGcbP47LIaNRu26hfvL+8oIndCdXhvSMmQez9LqCkJBg1SQPYYuy8yjiioPBOLZYYQ8+6xjfUXog5doHr8z88XHUdwOvcRhrD7Jk/gJErcqcS6kOC7+ATQP6KwIDAQAB"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),

    // Domain verification
    TXT("@", "google-site-verification=Il46n14lUBZwqw02imynLr7zs1i--VFwKLabVkvhxik")
);

D("slimrmm.io", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    SIMPLELOGIN("gowxudsbxpnqrjrejutbanxrbqgolq")
);

D("sshvault.app", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    SIMPLELOGIN("zowngavkktmpiemdzwibqwjhkxodsm")
);

D("limdm.com", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // GitHub Pages docs site
    CNAME("docs", "maltekiefer.github.io."),

    // Only Let's Encrypt may issue certificates for this domain
    CAA("@", "issue", "letsencrypt.org"),
    CAA("@", "issuewild", ";"),

    // Mail (Google Workspace, secondary domain of kiefer-networks.de)
    MX("@", 1, "smtp.google.com."),
    TXT("@", "v=spf1 include:_spf.google.com ~all"),
    TXT("google._domainkey", "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmOayvrALrngFJJGtBWc7DBVLlxIqNJ2OuuP0+l3o8OmKHSMIEWXCufwhrPKp9j5ql84QusTaduI24FycUe3ZPyFBz3O9pjVSfrlr44xGYYFVuZDsse8Rqgob1+lZRNZoDWaBrZr9XGFdFaysZtndQ4/1jaovEVO8AnXjIZyRSljsP4bUILmfbvWsXA12z+frGrOCxEQdeMnl1gbh+YWBhvZCrp990u6LeytSCWTsr5ORpbVL9Z2yPWMRFrmp5cGkShbMPBm4G79W6e+0IuooCJbFcGGty1VWPc2WeE/9NhKdgWru7u0M7HDSdDN+H6gKeYPRCXccRoSE2TPPGEiZgQIDAQAB"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),

    // Domain verification
    TXT("@", "google-site-verification=Jy2RcQLffnB1yQ-yKYH5Qqkt_hKbvvJ8gEQiV6xvyOo")
);
