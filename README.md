# Diagnose Tools

Openbare, zelfstandige diagnosetools van Microscience. PHP 8.2 of nieuwer met cURL, OpenSSL en DOM. Intl ondersteunt domeinnamen met diakrieten.

```sh
php -S 127.0.0.1:8080 index.php
```

- DNS toont A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, HTTPS, DS en DNSKEY via Cloudflare en Google, elke resolver in een eigen tab. Records staan per type op oplopende TTL. De SPF-controle signaleert syntaxisfouten en dubbele records. Geneste DNS-opvragingen worden niet doorgerekend.
- IP Lookup toont openbare IPv4- en IPv6-netwerkgegevens via IPinfo. Met geconfigureerde ipapi.is-toegang toont het ook netwerkprefix, netwerkhouder en signalen voor onder andere datacenter, VPN, proxy, Tor en misbruik.
- WHOIS toont publieke registratiegegevens via IANA RDAP en gebruikt indien nodig de WHOIS-server van de registry. Persoonlijke contactvelden worden niet getoond.
- SSL/TLS toont of het certificaat wordt vertrouwd, de resterende dagen, namen, sleutel, keten (met PEM), CAA en welke TLS-versies aanstaan. IPv4 en IPv6 met hetzelfde certificaat staan in één rapport. Intrekking wordt niet gecontroleerd.
- DMARC controleert het expliciete domeinrecord, beleid, syntaxis, dubbele records en externe autorisatie.
- SMTP controleert MX, PTR, banner, verbindingstijd, EHLO en STARTTLS. Er worden geen berichten verstuurd.
- Paginatest zet zelf https:// voor een domeinnaam en laadt de pagina in Chromium: schermafbeelding, laadtijd, verbeterpunten en een waterval per request. JavaScript wordt alleen uitgevoerd voor websites op de eigen server. De browser bereikt via een eigen proxy alleen publieke adressen op poort 80 en 443. Zonder Chromium op Linux haalt de test alleen het document en de bronnen uit HTML en CSS op.

## Bestanden

| Bestand | Inhoud |
|---|---|
| `index.php` | Beantwoordt elk verzoek: de pagina, de metingen (JSON) en de deellinks. Bevat ook de opmaak en het script van de pagina. |
| `Diagnostics.php` | De metingen: DNS, WHOIS, SSL/TLS, DMARC, SMTP, IP Lookup en de paginatest zonder browser. |
| `PageTest.php` | De paginatest in Chromium, met de eigen proxy die alleen publieke adressen toelaat. |
| `Reports.php` | Gedeelde rapporten: bewaren, publiceren en opruimen. |
| `Language.php` | Nederlands en Engels. De Nederlandse tekst is de sleutel, `EN` bevat de vertaling. |
| `Site.php` | Waar de tools draaien en welke naam en welk logo linksboven staan. |

Elk bestand begint met uitleg en bij elke functie staat wat ze doet (in het Engels).

## Eigen naam en logo

Pas `NAME` en `LOGO` bovenin `Site.php` aan. Op een statuswebsite van [RootPatrol](https://github.com/dzaal/RootPatrol-for-Plesk) hoeft dat niet: vanaf versie 2.27.130 plaatst RootPatrol deze tools zelf in `/diagnostics/`, met de naam en het logo uit **Instellingen › Openbare statuspagina's**.

## Op een webserver

Zet de bestanden in een map, bijvoorbeeld `/diagnostics/`. Laat de webserver de adressen `/dns/…`, `/ssl/…`, `/dmarc/…`, `/smtp/…`, `/whois/…`, `/paginatest/…` en `/ip/…` naar `index.php` sturen. Lukt dat alleen met een vast adres, geef dan het oorspronkelijke pad mee in `report_route`. Voorbeeld voor nginx:

```nginx
rewrite ^/((?:dns|ssl|dmarc|smtp|whois|paginatest|ip)/.+)$ /diagnostics/index.php?report_route=/$1 last;
```

## Veiligheid

De probes werken met publieke DNS en vastgezette publieke IP-adressen, vaste protocollen, time-outs en download- en requestlimieten. De openbare interface biedt geen open-relayprobe. Een meting geeft het perspectief van de server waarop deze tool draait. Eén bezoeker heeft 12 punten per minuut, alle bezoekers samen 36; een paginatest kost 2 punten, een andere meting 1.

## Rapporten en instellingen

Na een meting publiceert **Deel rapport** een momentopname met een link zoals /whois/example.com/<id>.
Een deellink blijft zeven dagen geldig. Paginatestlinks bewaren timings, paden en de schermafbeelding en laten querystrings weg.
Stel MICROSCIENCE_REPORT_DIR in op een schrijfbare map buiten de documentroot voor persistente opslag.
Voor ipapi.is wijst MICROSCIENCE_IPAPI_DIR naar een besloten map buiten de documentroot met een server-side config.json met de velden key en daily_limit. Zonder ingestelde map wordt .diagnose-ipapi naast de documentroot gebruikt. De applicatie verstuurt de sleutel in de X-API-Key-header en bewaart de gerapporteerde velden per IP tot de volgende UTC-dag. Bewaar de map met modus 0700 en config.json met modus 0600. Vernieuw deze configuratie wanneer de sleutel wijzigt.

De interface opent standaard in het Engels, of in het Nederlands als de statuspagina's van RootPatrol op Nederlands staan. De taalkeuze Nederlands geldt voor volgende bezoeken en gedeelde rapporten in dezelfde browser.

## WordPress

Installeer [Microscience Diagnostics](https://github.com/dzaal/diagnose-tools/tree/wordpress-plugin) op je eigen WordPress-site via de [plugin-ZIP](https://github.com/dzaal/diagnose-tools/archive/refs/heads/wordpress-plugin.zip). De plugin bevat alle zeven diagnosetools, gedeelde rapporten en een optionele publieke shortcode.
