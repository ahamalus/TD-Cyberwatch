"""Vulnerability intelligence: provider caches (public data, shared by all tenants) and per-website findings.

Public tables (no tenant data, not tenant-scoped):

* ``intel_provider_status``: health of each intelligence source (wordpress.org, Wordfence, NVD), so a failed or
  unconfigured source is reported as "information unavailable", never as "not vulnerable".
* ``component_releases``: the latest release and support status of a WordPress component on wordpress.org.
* ``vulnerability_records``: known vulnerabilities from the Wordfence Intelligence feed, one row per affected
  software (a vulnerability affecting two plugins gives two rows).
* ``cve_records``: NVD enrichment of a CVE (CVSS, description, CISA Known Exploited Vulnerabilities).

Tenant tables (row-level security): ``vulnerability_findings``, one row per known vulnerability affecting a
component installed on a website, kept after it is fixed (status ``remediated``) as history.
The per-component classification lives on ``software_installs``.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPk, utcnow

PROVIDERS = ("wordpress_org", "wordfence", "nvd")

# Component classifications. The first six are findings; "no_known_issues" means every check that could run found
# nothing (it is never shown as "secure": it depends on what the providers know).
CONFIRMED_VULNERABLE = "confirmed_vulnerable"
POTENTIALLY_VULNERABLE = "potentially_vulnerable"
UNSUPPORTED = "unsupported"
OUTDATED = "outdated"
UNAVAILABLE = "unavailable"
REMEDIATED = "remediated"
NO_KNOWN_ISSUES = "no_known_issues"
CLASSIFICATIONS = (CONFIRMED_VULNERABLE, POTENTIALLY_VULNERABLE, UNSUPPORTED, OUTDATED, UNAVAILABLE, REMEDIATED,
                   NO_KNOWN_ISSUES)


class IntelProviderStatus(Base):
    __tablename__ = "intel_provider_status"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    # ok | error | not_configured | disabled
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    detail: Mapped[str | None] = mapped_column(String(1000))
    records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_failure_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(1000))
    # api_version, feed, endpoint, http_status, vulnerabilities, note (no secrets)
    meta: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False, server_default=text("'{}'::jsonb"))


class ComponentRelease(UUIDPk, Base):
    __tablename__ = "component_releases"

    component_type: Mapped[str] = mapped_column(String(16), nullable=False)  # core | plugin | theme
    slug: Mapped[str] = mapped_column(String(200), nullable=False)
    # ok | closed (removed from wordpress.org) | not_found (not hosted there, e.g. premium) | error
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    latest_version: Mapped[str | None] = mapped_column(String(64))
    closed_reason: Mapped[str | None] = mapped_column(String(200))
    closed_date: Mapped[str | None] = mapped_column(String(32))
    last_updated: Mapped[str | None] = mapped_column(String(64))
    requires_wp: Mapped[str | None] = mapped_column(String(32))
    tested_wp: Mapped[str | None] = mapped_column(String(32))
    requires_php: Mapped[str | None] = mapped_column(String(32))
    detail: Mapped[str | None] = mapped_column(String(500))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (UniqueConstraint("component_type", "slug", name="uq_component_release"),)


class VulnerabilityRecord(UUIDPk, Base):
    __tablename__ = "vulnerability_records"

    source: Mapped[str] = mapped_column(String(32), nullable=False)  # wordfence
    external_id: Mapped[str] = mapped_column(String(100), nullable=False)
    component_type: Mapped[str] = mapped_column(String(16), nullable=False)
    slug: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    cve: Mapped[str | None] = mapped_column(String(32))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_rating: Mapped[str | None] = mapped_column(String(16))
    # [{"from": "*", "from_inclusive": true, "to": "1.2.3", "to_inclusive": true}]
    affected: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    patched_versions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    references: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    published_at: Mapped[str | None] = mapped_column(String(40))
    updated_at: Mapped[str | None] = mapped_column(String(40))
    description: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    cwe: Mapped[str | None] = mapped_column(String(200))
    cvss_vector: Mapped[str | None] = mapped_column(String(200))

    __table_args__ = (
        UniqueConstraint("source", "external_id", "component_type", "slug", name="uq_vulnerability_record"),
        Index("ix_vulnerability_records_component", "component_type", "slug"),
    )


class CveRecord(Base):
    __tablename__ = "cve_records"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # ok | not_found | error
    base_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(16))
    description: Mapped[str | None] = mapped_column(Text)
    kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_added: Mapped[str | None] = mapped_column(String(32))
    kev_due: Mapped[str | None] = mapped_column(String(32))
    kev_action: Mapped[str | None] = mapped_column(String(1000))
    vector: Mapped[str | None] = mapped_column(String(200))
    cwe: Mapped[str | None] = mapped_column(String(200))
    # NVD affected ranges for WordPress components: [{"product", "edition", "start", "start_inclusive", "end", "end_inclusive"}]
    cpe_ranges: Mapped[list] = mapped_column(JSONB, default=list, nullable=False, server_default=text("'[]'::jsonb"))
    source: Mapped[str | None] = mapped_column(String(120))
    detail: Mapped[str | None] = mapped_column(String(500))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class VulnerabilityFinding(UUIDPk, Base):
    __tablename__ = "vulnerability_findings"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    product: Mapped[str] = mapped_column(String(32), nullable=False)
    root: Mapped[str] = mapped_column(String(1024), nullable=False)
    slug: Mapped[str] = mapped_column(String(200), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    external_id: Mapped[str] = mapped_column(String(100), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    cve: Mapped[str | None] = mapped_column(String(32))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(16))
    # confirmed (installed version is in an affected range) | potential (version unknown or range unreadable)
    confidence: Mapped[str] = mapped_column(String(16), nullable=False)
    installed_version: Mapped[str | None] = mapped_column(String(64))
    patched_versions: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    references: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)  # open | remediated
    remediation_note: Mapped[str | None] = mapped_column(String(300))
    # Reasons to verify before treating the finding as confirmed: [{"code", "detail", "blocking": bool}]
    verification: Mapped[list] = mapped_column(JSONB, default=list, nullable=False, server_default=text("'[]'::jsonb"))
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    remediated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("website_id", "product", "root", "slug", "source", "external_id",
                         name="uq_vulnerability_finding"),
        Index("ix_vulnerability_findings_tenant", "tenant_id"),
        Index("ix_vulnerability_findings_website_status", "website_id", "status"),
    )
