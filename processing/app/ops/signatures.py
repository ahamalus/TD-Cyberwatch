"""Signatures.

Two clearly distinct kinds:
* Electronic signature (pdf.sign_electronic): a drawn/typed/uploaded signature image placed on the page plus an
  audit stamp. It shows intent but is NOT cryptographically bound to the document.
* Digital signature (pdf.sign_digital): a PAdES-style CMS signature (pyHanko) using the signer's PKCS#12
  certificate. Any later change to the signed bytes is detectable. Legal effect depends on the certificate's
  issuer and the jurisdiction — MetaStudio makes no legal-validity claim.
"""
from __future__ import annotations

import datetime as dt
import hashlib
from pathlib import Path

from ..detect import detect
from ..errors import InvalidInput, ProcessingError
from ..registry import op
from ..storage import Context


def _typed_signature_png(name: str, path: Path):
    from PIL import Image, ImageDraw, ImageFont
    font = None
    for f in ("DejaVuSerif-Italic.ttf", "DejaVuSans-Oblique.ttf", "DejaVuSans.ttf"):
        try:
            font = ImageFont.truetype(f, 96)
            break
        except OSError:
            continue
    font = font or ImageFont.load_default(size=96)
    probe = ImageDraw.Draw(Image.new("RGBA", (10, 10)))
    w, h = probe.textbbox((0, 0), name, font=font)[2:]
    im = Image.new("RGBA", (w + 40, h + 40), (255, 255, 255, 0))
    ImageDraw.Draw(im).text((20, 10), name, font=font, fill=(15, 32, 92, 255))
    im.save(path)


@op("pdf.sign_electronic", accepts={"pdf", "png", "jpeg"}, max_inputs=2)
def op_sign_electronic(ctx: Context):
    """Place a drawn/uploaded (2nd input) or typed signature with signer name and UTC timestamp."""
    import pymupdf
    from .pdf import open_fitz
    pdf_path = ctx.inputs[0]
    if detect(pdf_path).format != "pdf":
        raise InvalidInput("The first file must be the PDF to sign.")
    signer = str(ctx.params.get("signer_name", "")).strip()[:120]
    if not signer:
        raise InvalidInput("Signer name is required.")
    placements = ctx.params.get("placements") or [{"page": -1, "rect": None}]
    doc = open_fitz(pdf_path, ctx.params.get("password"))
    sig_img = ctx.inputs[1] if len(ctx.inputs) > 1 else None
    if sig_img is None:
        sig_img = ctx.out_dir / ".typed-signature.png"
        _typed_signature_png(str(ctx.params.get("typed_text") or signer), sig_img)
    elif detect(sig_img).format not in ("png", "jpeg"):
        raise InvalidInput("Signature image must be PNG or JPEG.")
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    original_sha = hashlib.sha256(pdf_path.read_bytes()).hexdigest()
    for pl in placements:
        pi = int(pl.get("page", -1))
        page = doc[pi if pi < 0 else pi - 1]
        r = page.rect
        rect = pymupdf.Rect(*pl["rect"]) if pl.get("rect") else pymupdf.Rect(r.x1 - 230, r.y1 - 120, r.x1 - 40, r.y1 - 60)
        page.insert_image(rect, filename=str(sig_img), keep_proportion=True, overlay=True)
        page.insert_text((rect.x0, rect.y1 + 11), f"Electronically signed by {signer}", fontsize=7, color=(0.2, 0.25, 0.4))
        page.insert_text((rect.x0, rect.y1 + 20), ts, fontsize=7, color=(0.2, 0.25, 0.4))
    doc.set_metadata({**(doc.metadata or {}), "modDate": pymupdf.get_pdf_now()})
    dst = ctx.output(ctx.input_names[0])
    doc.save(dst, garbage=3, deflate=True)
    if sig_img.name == ".typed-signature.png":
        sig_img.unlink(missing_ok=True)
    return {"type": "electronic", "signer": signer, "signed_at": ts, "placements": len(placements),
            "original_sha256": original_sha,
            "signed_sha256": hashlib.sha256(dst.read_bytes()).hexdigest(),
            "notice": "Electronic signature image — not cryptographically bound. Use a digital signature for tamper evidence."}


@op("pdf.sign_digital", accepts={"pdf", "binary", "other"}, min_inputs=2, max_inputs=3)
def op_sign_digital(ctx: Context):
    """Cryptographically sign with the signer's PKCS#12 (.p12/.pfx) as 2nd input; optional signature image 3rd."""
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    pdf_path, p12 = ctx.inputs[0], ctx.inputs[1]
    if detect(pdf_path).format != "pdf":
        raise InvalidInput("The first file must be the PDF to sign.")
    pw = ctx.params.get("certificate_password")
    try:
        signer = signers.SimpleSigner.load_pkcs12(str(p12), passphrase=pw.encode() if pw else None)
    except Exception as exc:
        raise InvalidInput("The certificate file could not be opened. Check it is a PKCS#12 (.p12/.pfx) file and the password is correct.") from exc
    if signer is None:
        raise InvalidInput("The certificate file could not be opened (wrong password?).")
    field_name = "Signature" + dt.datetime.now().strftime("%Y%m%d%H%M%S")
    reason = str(ctx.params.get("reason", "Document approval"))[:200]
    location = str(ctx.params.get("location", ""))[:120] or None
    meta = signers.PdfSignatureMetadata(field_name=field_name, reason=reason, location=location,
                                        md_algorithm="sha256")
    dst = ctx.output(ctx.input_names[0])
    with open(pdf_path, "rb") as inf:
        w = IncrementalPdfFileWriter(inf, strict=False)
        if ctx.params.get("visible", True):
            page = int(ctx.params.get("page", 1)) - 1
            box = tuple(ctx.params.get("rect") or (40, 40, 260, 110))
            fields.append_signature_field(w, fields.SigFieldSpec(sig_field_name=field_name, on_page=page, box=box))
        with open(dst, "wb") as outf:
            signers.PdfSigner(meta, signer=signer).sign_pdf(w, output=outf)
    cert = signer.signing_cert
    return {"type": "digital", "field": field_name, "algorithm": "SHA-256 / CMS (PAdES baseline B)",
            "signer_subject": cert.subject.human_friendly, "issuer": cert.issuer.human_friendly,
            "valid_from": str(cert["tbs_certificate"]["validity"]["not_before"].native),
            "valid_to": str(cert["tbs_certificate"]["validity"]["not_after"].native),
            "self_signed": cert.self_signed in ("yes", "maybe"),
            "notice": "Integrity protection is cryptographic. Trust depends on whether the recipient trusts the issuing CA; "
                      "MetaStudio makes no claim of legal validity."}


def _trust_roots() -> list:
    """Load the configured CA bundle explicitly (implicit OS trust stores are deprecated in certvalidator)."""
    from asn1crypto import pem, x509
    from ..config import get_settings
    path = Path(get_settings().trust_roots_pem)
    roots = []
    if path.is_file():
        for _, _, der in pem.unarmor(path.read_bytes(), multiple=True):
            try:
                roots.append(x509.Certificate.load(der))
            except Exception:
                continue
    return roots


@op("pdf.verify_signatures", accepts={"pdf"})
def op_verify(ctx: Context):
    """Verify embedded digital signatures: integrity, coverage, signer, trust status."""
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    results = []
    with open(ctx.one(), "rb") as fh:
        r = PdfFileReader(fh, strict=False)
        sigs = r.embedded_signatures
        if not sigs:
            return {"signatures": [], "signed": False,
                    "message": "This PDF has no digital signatures (an image of a signature is not a digital signature)."}
        vc = ValidationContext(trust_roots=_trust_roots(), allow_fetching=False)
        for s in sigs:
            try:
                st = validate_pdf_signature(s, vc)
                results.append({
                    "field": s.field_name, "intact": st.intact, "valid": st.valid, "trusted": st.trusted,
                    "coverage": st.coverage.name if st.coverage else None,
                    "modification_level": st.modification_level.name if st.modification_level else None,
                    "signer": st.signing_cert.subject.human_friendly if st.signing_cert else None,
                    "issuer": st.signing_cert.issuer.human_friendly if st.signing_cert else None,
                    "signing_time": str(st.signer_reported_dt) if st.signer_reported_dt else None,
                    "timestamp_validated": st.timestamp_validity is not None,
                    "summary": st.summary(),
                })
            except Exception as exc:
                results.append({"field": s.field_name, "error": str(exc)[:300], "intact": False, "valid": False})
    return {"signed": True, "signatures": results,
            "all_intact": all(x.get("intact") for x in results),
            "note": "'trusted' requires the signer's certificate to chain to a trust root configured on this server; "
                    "revocation checks are not performed offline."}
