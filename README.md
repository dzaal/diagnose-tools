# Diagnose Tools

Openbare, zelfstandige diagnosetools van Microscience. PHP 8.2 of nieuwer met cURL, OpenSSL en DOM. Intl ondersteunt domeinnamen met diakrieten.

```sh
php -S 127.0.0.1:8080 index.php
```

- DNS toont A, AAAA, CNAME, NS, SOA, MX, TXT, CAA, HTTPS, DS en DNSKEY via Cloudflare en Google, elke resolver in een eigen tab. Records staan per type op oplopende TTL. De SPF-controle signaleert syntaxisfouten en dubbele records. Geneste DNS-opvragingen worden niet doorgerekend.
- IP Lookup toont openbare IPv4- en IPv6-netwerkgegevens met een link naar IPinfo.
- WHOIS toont publieke registratiegegevens via IANA RDAP en gebruikt indien nodig de WHOIS-server van de registry. Persoonlijke contactvelden worden niet getoond.
- SSL/TLS toont of het certificaat wordt vertrouwd, de resterende dagen, namen, sleutel, keten (met PEM), CAA en welke TLS-versies aanstaan. IPv4 en IPv6 met hetzelfde certificaat staan in één rapport. Intrekking wordt niet gecontroleerd.
- DMARC controleert het expliciete domeinrecord, beleid, syntaxis, dubbele records en externe autorisatie.
- SMTP controleert MX, PTR, banner, verbindingstijd, EHLO en STARTTLS. Er worden geen berichten verstuurd.
- Paginatest zet zelf https:// voor een domeinnaam en toont redirects, het document, statische bronnen en HTTP-timings. De test voert geen JavaScript uit.

De probes werken met publieke DNS en vastgezette publieke IP-adressen, vaste protocollen, time-outs en download- en requestlimieten. De openbare interface biedt geen open-relayprobe. Een meting geeft het perspectief van de server waarop deze tool draait.

Na een meting publiceert **Deel rapport** een momentopname met een link zoals /whois/example.com/<id>.
Een deellink blijft zeven dagen geldig. Paginatestlinks bewaren timings en paden en laten querystrings weg.
Stel MICROSCIENCE_REPORT_DIR in op een schrijfbare map buiten de documentroot voor persistente opslag.
De interface opent standaard in het Engels. De taalkeuze Nederlands geldt voor volgende bezoeken en gedeelde rapporten in dezelfde browser.
