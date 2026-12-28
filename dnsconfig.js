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

// Mail at mailbox.org (custom domain).
//   domain:       zone name, used for the DMARC and TLS-RPT report addresses
//   verification: value of the mailbox.org domain verification TXT
function MAILBOX_ORG(domain, verification) {
    return [
        MX("@", 10, "mxext1.mailbox.org."),
        MX("@", 10, "mxext2.mailbox.org."),
        MX("@", 10, "mxext3.mailbox.org."),
        MX("@", 10, "mxext4.mailbox.org."),

        // DKIM: mailbox.org holds the keys, the CNAMEs let them rotate without
        // a DNS change here.
        CNAME("mbo0001._domainkey", "mbo0001._domainkey.mailbox.org."),
        CNAME("mbo0002._domainkey", "mbo0002._domainkey.mailbox.org."),
        CNAME("mbo0003._domainkey", "mbo0003._domainkey.mailbox.org."),
        CNAME("mbo0004._domainkey", "mbo0004._domainkey.mailbox.org."),

        // mailbox.org documents ~all; kept at -all since all outbound goes there.
        TXT("@", "v=spf1 include:mailbox.org -all"),
        TXT("_dmarc", "v=DMARC1; p=quarantine; rua=mailto:dmarc@" + domain + "; ruf=mailto:dmarc@" + domain + "; fo=1; adkim=s; aspf=s; pct=100"),
        TXT("_smtp._tls", "v=TLSRPTv1; rua=mailto:tlsrpt@" + domain),
        TXT("6ae9c48470696c7c52507e8c3ae83e0d888df6c7", verification),

        // Client autodiscovery via SRV (RFC 6186). No autoconfig/autodiscover
        // CNAMEs: mailbox.org only has certificates for its own hostnames, so a
        // CNAME under this domain would fail TLS validation in the clients.
        SRV("_autodiscover._tcp", 0, 1, 443, "auto.mailbox.org."),
        SRV("_imaps._tcp", 0, 1, 993, "imap.mailbox.org."),
        SRV("_submissions._tcp", 0, 1, 465, "smtp.mailbox.org.")
    ];
}

// Mail at Proton Mail (custom domain).
//   domain:       zone name, used for the TLS-RPT report address
//   verification: value of the protonmail-verification TXT
//   dkim:         per domain ID in the DKIM targets shown by Proton
function PROTON(domain, verification, dkim) {
    var target = ".domainkey." + dkim + ".domains.proton.ch.";
    return [
        MX("@", 10, "mail.protonmail.ch."),
        MX("@", 20, "mailsec.protonmail.ch."),
        CNAME("protonmail._domainkey", "protonmail" + target),
        CNAME("protonmail2._domainkey", "protonmail2" + target),
        CNAME("protonmail3._domainkey", "protonmail3" + target),
        TXT("@", "v=spf1 include:_spf.protonmail.ch ~all"),
        TXT("_dmarc", "v=DMARC1; p=quarantine"),
        TXT("_smtp._tls", "v=TLSRPTv1; rua=mailto:tlsrpt@" + domain),
        TXT("@", "protonmail-verification=" + verification)
    ];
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
// kiefer-networks.de (mail at Proton Mail)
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
    A("mdm", KN_HOST_V4), AAAA("mdm", KN_HOST_V6),
    A("docs", KN_HOST_V4), AAAA("docs", KN_HOST_V6),
    A("usage", KN_HOST_V4), AAAA("usage", KN_HOST_V6),
    A("notes", KN_HOST_V4), AAAA("notes", KN_HOST_V6),

    // Only Let's Encrypt may issue certificates (GitHub Pages and the host both use it)
    CAA("@", "issue", "letsencrypt.org"),
    CAA("@", "issuewild", ";"),

    // Mail
    PROTON("kiefer-networks.de", "70360223ffe0f92ba3adca81b172c9f5f1fd8df6",
        "dyxl53h76owmnlvomebmdm66swevq7smwbnriazrnjgagyexjkjma"),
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

// ---------------------------------------------------------------------------
// Mail at Proton Mail
// ---------------------------------------------------------------------------

D("pinlo.me", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    CNAME("*", "eu1.netbird.services."),
    PROTON("pinlo.me", "a33ab0d8b32683e11dce692f17dd94ab5ef778d1",
        "dttdqoifvc467cthj4vjvvvonz432fazndtznw5d2jbsmhkmpf5gq")
);

D("limdm.com", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,

    // GitHub Pages docs site
    CNAME("docs", "maltekiefer.github.io."),

    // Only Let's Encrypt may issue certificates for this domain
    CAA("@", "issue", "letsencrypt.org"),
    CAA("@", "issuewild", ";"),

    // Mail
    PROTON("limdm.com", "cdde6e5b749906d7c342357a5acffc290753b8be",
        "dsrxhozyksbzoaxbcztymed7cq6yd7f7rgboeldu3exigcfyhc4pa")
);

// ---------------------------------------------------------------------------
// Mail at mailbox.org
// ---------------------------------------------------------------------------

D("p37.nexus", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    MAILBOX_ORG("p37.nexus", "59d36b6cbc4ea9e4ea241dba6c4f7cc56e29ff27")
);

D("debgen.org", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    GITHUB_PAGES,
    CNAME("www", "maltekiefer.github.io."),

    // Only Let's Encrypt may issue certificates (GitHub Pages uses it)
    CAA("@", "issue", "letsencrypt.org"),
    CAA("@", "issuewild", ";"),

    // Mail
    MAILBOX_ORG("debgen.org", "9a52cfec4528232e2b2eb16b7aecb8d8dd664687")
);

D("slimrmm.io", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    MAILBOX_ORG("slimrmm.io", "a0e340453f6e126239ef83e9bc51db5d80e41c80")
);

D("sshvault.app", REG_NONE, DnsProvider(DSP_DESEC),
    DefaultTTL(3600),
    DESEC_NS_TTL,
    MAILBOX_ORG("sshvault.app", "12aafb2114d6d6d4865d145c90f65ab3ec04ec8a")
);
