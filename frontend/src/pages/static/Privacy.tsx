import { Link } from 'react-router-dom'
import { ProsePage } from './Prose'

export default function Privacy() {
  return (
    <ProsePage eyebrow="Legal" title="Privacy Policy" intro="This policy explains what data TrustData MetaStudio processes, why, and the choices you have.">
      <section>
        <h2>Data we process</h2>
        <ul>
          <li><strong>Account data:</strong> your name, email address, password hash, preferences (language and time zone) and, if enabled, two-factor authentication settings.</li>
          <li><strong>Files you upload</strong> and the results our tools produce, together with technical information about them (format, size, hash, scan status).</li>
          <li><strong>Usage data:</strong> the jobs you run, their parameters (excluding passwords and other secrets), status and timing, used for history, quotas and billing.</li>
          <li><strong>Billing data:</strong> plan, invoices and payment status. Card or bank details are handled by the payment provider you choose; we do not store them.</li>
          <li><strong>Support data:</strong> messages you send to our support team.</li>
        </ul>
      </section>
      <section>
        <h2>Why we process it</h2>
        <p>To provide the service you request (running tools on your files), to secure your account, to enforce plan limits, to bill you, and to answer support requests. We do not sell your data or use your files to train AI models.</p>
      </section>
      <section>
        <h2>AI features</h2>
        <p>When you run a tool marked “AI”, the extracted text of your document is sent to the AI provider configured by the platform operator to generate the result. No document content is sent to an AI provider for any other tool.</p>
      </section>
      <section>
        <h2>Retention</h2>
        <p>Files are deleted automatically when their retention period ends (the expiry is shown for each file). You can delete files at any time. Account data is kept while your account is active and removed when you delete your account, except where we must keep records (for example invoices) by law.</p>
      </section>
      <section>
        <h2>Your rights</h2>
        <p>You can access and export your data and delete your account from <Link to="/settings">Settings</Link>. You can correct your profile at any time. For other requests, contact Support.</p>
      </section>
      <section>
        <h2>Cookies</h2>
        <p>We use essential cookies only: a session cookie to keep you signed in and a CSRF token cookie to protect form submissions. Your theme preference is stored in your browser’s local storage.</p>
      </section>
      <section>
        <h2>Changes</h2>
        <p>We will notify signed-in users of material changes to this policy through the dashboard.</p>
      </section>
    </ProsePage>
  )
}
