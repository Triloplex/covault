import encodings.idna
import codecs

def _ensure_idna():
    try:
        codecs.lookup("idna")
        return
    except LookupError:
        pass
    try:
        import encodings.idna  # noqa: F401
        codecs.lookup("idna")
        return
    except Exception:
        pass
    import encodings.ascii as _ascii
    _orig = codecs.lookup

    def _lookup(name):
        try:
            return _orig(name)
        except LookupError:
            if name.lower() in ("idna", "idna2008"):
                return codecs.CodecInfo(
                    name="idna",
                    encode=_ascii.encode,
                    decode=_ascii.decode,
                )
            raise

    codecs.register(_lookup)

def post_fork(server, worker):
    _ensure_idna()
