import os
from functools import lru_cache

try:
    import geoip2.database
    import geoip2.errors
    GEOIP_INSTALLED = True
except ImportError:
    GEOIP_INSTALLED = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GEOIP_DB = os.environ.get("GEOIP_DB", os.path.join(BASE_DIR, "GeoLite2-City.mmdb"))
# Optional: GeoLite2 ASN (tot de la MaxMind, acelasi cont gratuit). Spune a cui e reteaua
# (ex. AS14061 DigitalOcean): botii stau des la cativa furnizori de VPS. Lipseste -> fara ASN.
ASN_DB = os.environ.get("ASN_DB", os.path.join(BASE_DIR, "GeoLite2-ASN.mmdb"))

reader = None
asn_reader = None


def geo_available():
    """True daca avem si biblioteca geoip2, si fisierul cu baza de date."""
    return GEOIP_INSTALLED and os.path.exists(GEOIP_DB)


def open_reader():
    global reader
    if reader is None and geo_available():
        reader = geoip2.database.Reader(GEOIP_DB)
    return reader


def asn_available():
    return GEOIP_INSTALLED and os.path.exists(ASN_DB)


def open_asn_reader():
    global asn_reader
    if asn_reader is None and asn_available():
        asn_reader = geoip2.database.Reader(ASN_DB)
    return asn_reader


def asn_lookup(ip):
    """{'asn': 14061, 'as_org': 'DIGITALOCEAN-ASN'} sau {} daca nu stim."""
    db = open_asn_reader()
    if db is None or not ip:
        return {}
    try:
        answer = db.asn(ip)
    except (geoip2.errors.AddressNotFoundError, ValueError):
        return {}
    return {"asn": answer.autonomous_system_number, "as_org": answer.autonomous_system_organization}


# Tinem minte ultimele 50.000 de IP-uri cautate (cativa MB): botii revin des, dar un dictionar
# fara limita ar creste la nesfarsit pe un server care ruleaza luni intregi.
@lru_cache(maxsize=50_000)
def geo_lookup(ip):
    """Tara, orasul si coordonatele unui IP (+ ASN-ul, daca e baza ASN). None daca nu stim
    (IP privat, lipsa bazei)."""
    db = open_reader()
    if db is None or not ip:
        return None
    try:
        answer = db.city(ip)
    except (geoip2.errors.AddressNotFoundError, ValueError):
        return None
    found = {
        "country_code": answer.country.iso_code,
        "country": answer.country.name,
        "city": answer.city.name,
        "lat": answer.location.latitude,
        "lon": answer.location.longitude,
    }
    found.update(asn_lookup(ip))
    return found
