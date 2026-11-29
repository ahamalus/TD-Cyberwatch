import { ProsePage } from './Prose'

export default function Security() {
  return (
    <ProsePage eyebrow="Trust" title="Security & data processing" intro="How TrustData MetaStudio handles your files, from upload to deletion — and exactly where each kind of processing happens.">
      <section>
        <h2>Where your files are processed</h2>
        <ul>
          <li>
            <strong>In your browser (local):</strong> page previews, thumbnails in the page organiser and PDF editor, text search inside the viewer, drawing annotations and signatures, and image crop selection are rendered locally with your browser. Files you drop on the home page stay in the browser until you sign in and run a tool.
          </li>
          <li>
            <strong>On the platform (server):</strong> every tool — metadata extraction and editing, PDF operations, conversion, image and media processing, OCR, forensics and local entity/sensitive-data detection — runs on the platform’s own processing service. Your files are not sent to third parties for these operations.
          </li>
          <li>
            <strong>At the AI provider (only for AI tools):</strong> tools marked “AI” send the document’s extracted text to the AI provider configured by the platform operator, and only when you press Run. Tool pages show this notice before you start.
          </li>
        </ul>
      </section>
      <section>
        <h2>In transit and at rest</h2>
        <ul>
          <li>Connections to the platform are encrypted with TLS.</li>
          <li>Files are stored in private storage scoped to your account or organisation workspace. They are never publicly listed.</li>
          <li>Downloads use signed links that expire after a short time (minutes), generated only for authorised users.</li>
          <li>Previews are served only to your authenticated session.</li>
        </ul>
      </section>
      <section>
        <h2>Retention and deletion</h2>
        <ul>
          <li>Uploads and results carry an expiry date shown in your Files list; they are deleted automatically when the retention period configured for your plan or workspace ends.</li>
          <li>You can delete any file at any time. Deletion removes it from storage.</li>
          <li>You can export your data or delete your account from Settings.</li>
        </ul>
      </section>
      <section>
        <h2>Malware scanning and file validation</h2>
        <p>Files are identified by their content, not just their extension, and mismatches are flagged. Executables and unknown types are rejected. When malware scanning is enabled on the platform, each upload is scanned and its scan status is shown on the file.</p>
      </section>
      <section>
        <h2>Passwords and secrets</h2>
        <p>Passwords you enter for protected PDFs or certificates are used for the job that needs them and are never stored. MetaStudio does not crack or bypass document passwords — you must know the password and be authorised to process the document.</p>
      </section>
      <section>
        <h2>Verification by design</h2>
        <p>Operations report what they actually did: metadata edits are re-read from the output file, metadata removal is checked, redactions are verified as unrecoverable, and AI answers cite the pages they rely on.</p>
      </section>
      <section>
        <h2>Account security</h2>
        <ul>
          <li>Two-factor authentication with any TOTP authenticator app, with one-time recovery codes.</li>
          <li>Session cookies are HTTP-only and protected against cross-site request forgery.</li>
          <li>API keys and webhook signing secrets are shown once and can be revoked at any time; webhook deliveries are signed with HMAC-SHA256.</li>
        </ul>
      </section>
      <section>
        <h2>Reporting a vulnerability</h2>
        <p>If you believe you have found a security issue, please contact us through Support with the category “Technical” and include steps to reproduce. Please do not access other users’ data while testing.</p>
      </section>
    </ProsePage>
  )
}
