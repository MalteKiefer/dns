// Registrar is managed outside of DNSControl, so use the built-in no-op registrar.
var REG_INWX = NewRegistrar("none");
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
// kiefer-networks.de (mail at Google Workspace)
// ---------------------------------------------------------------------------

// Self-hosted services all run on the same host.
var KN_HOST_V4 = "2.29.138.139";
var KN_HOST_V6 = "2a01:4f9:c015:e215::1";

D("kiefer-networks.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Web (GitHub Pages)
    A("@", "185.199.108.153"),
    A("@", "185.199.109.153"),
    A("@", "185.199.110.153"),
    A("@", "185.199.111.153"),
    AAAA("@", "2606:50c0:8000::153"),
    AAAA("@", "2606:50c0:8001::153"),
    AAAA("@", "2606:50c0:8002::153"),
    AAAA("@", "2606:50c0:8003::153"),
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
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    // TODO: add TXT("google._domainkey", "v=DKIM1; k=rsa; p=...") from Admin console > Gmail > Authenticate email

    // Domain verification
    TXT("@", "google-site-verification=6sBUsOcFkB8ZGJmqSd4j6gC04NTN5-Ymoxz-pYC88ic"),
    TXT("@", "apple-domain-verification=PLwAiO310kQfChn8")
);

// ---------------------------------------------------------------------------
// lighthouse-bayreuth.de (Microsoft 365 mail)
// ---------------------------------------------------------------------------

D("lighthouse-bayreuth.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(86400),
    DESEC_NS_TTL,

    // Web
    A("@", "103.241.50.181"),
    AAAA("@", "2a0a:51c1:0:29::181"),
    A("www", "103.241.50.181"),
    AAAA("www", "2a0a:51c1:0:29::181"),

    // Mail (Exchange Online)
    MX("@", 0, "lighthousebayreuth-de02e.mail.protection.outlook.com."),
    TXT("@", "v=spf1 include:spf.protection.outlook.com -all"),
    TXT("_dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@lighthouse-bayreuth.de; adkim=s; aspf=s"),
    CNAME("autodiscover", "autodiscover.outlook.com."),
    CNAME("selector1._domainkey", "selector1-lighthousebayreuth-de02e._domainkey.fcgbayreuth.onmicrosoft.com."),
    CNAME("selector2._domainkey", "selector2-lighthousebayreuth-de02e._domainkey.fcgbayreuth.onmicrosoft.com."),

    // Microsoft device management / enrollment
    CNAME("enterpriseenrollment", "enterpriseenrollment-s.manage.microsoft.com."),
    CNAME("enterpriseregistration", "enterpriseregistration.windows.net.")
);

// ---------------------------------------------------------------------------
// lighthouse-franken.de
// ---------------------------------------------------------------------------

D("lighthouse-franken.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(86400),
    DESEC_NS_TTL,

    // Web
    A("@", "103.241.50.181"),
    AAAA("@", "2a0a:51c1:0:29::181"),
    A("www", "103.241.50.181"),
    AAAA("www", "2a0a:51c1:0:29::181"),

    // Mail (Exchange Online)
    MX("@", 0, "lighthousefranken-de02e.mail.protection.outlook.com."),
    // The @ TXT RRset shares one TTL, so keep both records at 3600.
    TXT("@", "v=spf1 include:spf.protection.outlook.com -all", TTL(3600)),
    TXT("@", "MS=ms27590614", TTL(3600)),
    TXT("_dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@lighthouse-franken.de; adkim=s; aspf=s"),
    CNAME("autodiscover", "autodiscover.outlook.com."),
    CNAME("selector1._domainkey", "selector1-lighthousefranken-de02e._domainkey.fcgbayreuth.q-v1.dkim.mail.microsoft."),
    CNAME("selector2._domainkey", "selector2-lighthousefranken-de02e._domainkey.fcgbayreuth.q-v1.dkim.mail.microsoft."),

    // Microsoft device management / enrollment
    CNAME("enterpriseenrollment", "enterpriseenrollment-s.manage.microsoft.com."),
    CNAME("enterpriseregistration", "enterpriseregistration.windows.net.")
);

// ---------------------------------------------------------------------------
// lighthouse-kirche.de (Microsoft 365 mail)
// ---------------------------------------------------------------------------

D("lighthouse-kirche.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(86400),
    DESEC_NS_TTL,

    // Web
    A("@", "103.241.50.181"),
    AAAA("@", "2a0a:51c1:0:29::181"),
    A("www", "103.241.50.181"),
    AAAA("www", "2a0a:51c1:0:29::181"),

    // Mail (Exchange Online)
    MX("@", 0, "lighthousekirche-de02e.mail.protection.outlook.com."),
    TXT("@", "v=spf1 include:spf.protection.outlook.com -all"),
    TXT("@", "MS=ms75357718"),
    TXT("_dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@lighthouse-kirche.de; adkim=s; aspf=s"),
    CNAME("autodiscover", "autodiscover.outlook.com."),
    CNAME("selector1._domainkey", "selector1-lighthousekirche-de02e._domainkey.fcgbayreuth.y-v1.dkim.mail.microsoft."),
    CNAME("selector2._domainkey", "selector2-lighthousekirche-de02e._domainkey.fcgbayreuth.y-v1.dkim.mail.microsoft."),

    // Microsoft device management / enrollment
    CNAME("enterpriseenrollment", "enterpriseenrollment-s.manage.microsoft.com."),
    CNAME("enterpriseregistration", "enterpriseregistration.windows.net.")
);

// ---------------------------------------------------------------------------
// lighthouse-kirchen.de (Microsoft 365 mail)
// ---------------------------------------------------------------------------

D("lighthouse-kirchen.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(86400),
    DESEC_NS_TTL,

    // Web
    A("@", "103.241.50.181"),
    AAAA("@", "2a0a:51c1:0:29::181"),
    A("www", "103.241.50.181"),
    AAAA("www", "2a0a:51c1:0:29::181"),

    // Mail (Exchange Online)
    MX("@", 0, "lighthousekirchen-de02e.mail.protection.outlook.com."),
    TXT("@", "v=spf1 include:spf.protection.outlook.com -all"),
    TXT("@", "MS=ms93567930"),
    TXT("_dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@lighthouse-kirchen.de; adkim=s; aspf=s"),
    CNAME("autodiscover", "autodiscover.outlook.com."),
    CNAME("selector1._domainkey", "selector1-lighthousekirchen-de02e._domainkey.fcgbayreuth.y-v1.dkim.mail.microsoft."),
    CNAME("selector2._domainkey", "selector2-lighthousekirchen-de02e._domainkey.fcgbayreuth.y-v1.dkim.mail.microsoft."),

    // Microsoft device management / enrollment
    CNAME("enterpriseenrollment", "enterpriseenrollment-s.manage.microsoft.com."),
    CNAME("enterpriseregistration", "enterpriseregistration.windows.net.")
);

// ---------------------------------------------------------------------------
// lighthouse-kronach.de (Microsoft 365 mail)
// ---------------------------------------------------------------------------

D("lighthouse-kronach.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(86400),
    DESEC_NS_TTL,

    // Web
    A("@", "103.241.50.181"),
    AAAA("@", "2a0a:51c1:0:29::181"),
    A("www", "103.241.50.181"),
    AAAA("www", "2a0a:51c1:0:29::181"),

    // Mail (Exchange Online)
    MX("@", 0, "lighthousekronach-de02e.mail.protection.outlook.com."),
    TXT("@", "v=spf1 include:spf.protection.outlook.com -all"),
    TXT("@", "MS=ms24832700"),
    TXT("_dmarc", "v=DMARC1; p=none; rua=mailto:dmarc@lighthouse-kronach.de; adkim=s; aspf=s"),
    CNAME("autodiscover", "autodiscover.outlook.com."),
    CNAME("selector1._domainkey", "selector1-lighthousekronach-de02e._domainkey.fcgbayreuth.p-v1.dkim.mail.microsoft."),
    CNAME("selector2._domainkey", "selector2-lighthousekronach-de02e._domainkey.fcgbayreuth.p-v1.dkim.mail.microsoft."),

    // Microsoft device management / enrollment
    CNAME("enterpriseenrollment", "enterpriseenrollment-s.manage.microsoft.com."),
    CNAME("enterpriseregistration", "enterpriseregistration.windows.net."),

    // deSEC servfail challenge token
    TXT("_servfail-challenge", ".RAuOQuyZYgkyya508M5TNb79vEmA", TTL(3600))
);

// ---------------------------------------------------------------------------
// mailgermania.de (SimpleLogin mail)
// ---------------------------------------------------------------------------

D("mailgermania.de", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // SPF / DMARC
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s")
);

// ---------------------------------------------------------------------------
// p37.nexus (mail at SimpleLogin)
// ---------------------------------------------------------------------------

D("p37.nexus", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // TXT
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    TXT("@", "sl-verification=nfecsxestfpqfprhrwvvquavpijqto")
);
// ---------------------------------------------------------------------------
// pinlo.me (mail at SimpleLogin)
// ---------------------------------------------------------------------------

D("pinlo.me", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    CNAME("*", "eu1.netbird.services."),

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // TXT
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    TXT("@", "sl-verification=dsqxnqgkzdembgyvvzddslxtsjgtfp")
);

// ---------------------------------------------------------------------------
// debgen.org (mail at SimpleLogin)
// ---------------------------------------------------------------------------

D("debgen.org", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Web
    A("@", "185.199.108.153"),
    A("@", "185.199.109.153"),
    A("@", "185.199.110.153"),
    A("@", "185.199.111.153"),
    AAAA("@", "2606:50c0:8000::153"),
    AAAA("@", "2606:50c0:8001::153"),
    AAAA("@", "2606:50c0:8002::153"),
    AAAA("@", "2606:50c0:8003::153"),

    CNAME("www", "maltekiefer.github.io."),

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // TXT
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    TXT("@", "sl-verification=nxbyddvtcktlaanbsukvsojvmjhsyx")
);

// ---------------------------------------------------------------------------
// slimrmm.io (mail at SimpleLogin)
// ---------------------------------------------------------------------------

D("slimrmm.io", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // TXT
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    TXT("@", "sl-verification=gowxudsbxpnqrjrejutbanxrbqgolq")
);

// ---------------------------------------------------------------------------
// sshvault.app (mail at SimpleLogin)
// ---------------------------------------------------------------------------

D("sshvault.app", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // TXT
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    TXT("@", "sl-verification=zowngavkktmpiemdzwibqwjhkxodsm")
);

// ---------------------------------------------------------------------------
// limdm.com (mail at SimpleLogin)
// ---------------------------------------------------------------------------

D("limdm.com", REG_INWX, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // Mail (SimpleLogin)
    MX("@", 10, "mx1.simplelogin.co."),
    MX("@", 20, "mx2.simplelogin.co."),
    CNAME("dkim._domainkey", "dkim._domainkey.simplelogin.co."),
    CNAME("dkim02._domainkey", "dkim02._domainkey.simplelogin.co."),
    CNAME("dkim03._domainkey", "dkim03._domainkey.simplelogin.co."),

    // TXT
    TXT("@", "v=spf1 include:simplelogin.co ~all"),
    TXT("_dmarc", "v=DMARC1; p=quarantine; pct=100; adkim=s; aspf=s"),
    TXT("@", "sl-verification=mfkhtbkycpqwgmhkhgprjxezsnikxk"),

    // GitHub Pages docs site
    CNAME("docs", "maltekiefer.github.io.", TTL(3600)),

    // Only Let's Encrypt may issue certificates for this domain
    CAA("@", "issue", "letsencrypt.org")
);
