import { ProsePage } from './Prose'

export default function Terms() {
  return (
    <ProsePage eyebrow="Legal" title="Terms of Service" intro="These terms govern your use of TrustData MetaStudio.">
      <section>
        <h2>Your account</h2>
        <p>You are responsible for keeping your credentials secure and for activity under your account. Use two-factor authentication to protect it.</p>
      </section>
      <section>
        <h2>Acceptable use</h2>
        <ul>
          <li>Only upload files you have the right to process.</li>
          <li>Only remove passwords from, sign, or edit documents you own or are authorised to process.</li>
          <li>Do not upload malware, attempt to disrupt the service, or access data that is not yours.</li>
          <li>Do not use the service to violate the privacy or rights of others.</li>
        </ul>
      </section>
      <section>
        <h2>Your content</h2>
        <p>You keep all rights to your files. You grant us only the permissions needed to store and process them to provide the service you request.</p>
      </section>
      <section>
        <h2>AI output</h2>
        <p>AI-generated summaries, answers and analyses can contain errors. They are not legal, financial or professional advice. Verify important information against the cited pages.</p>
      </section>
      <section>
        <h2>Plans, credits and billing</h2>
        <p>Paid plans renew automatically until cancelled. Cancelling keeps your plan until the end of the current period. Credits are consumed per job as shown on each tool. Prices are shown before checkout.</p>
      </section>
      <section>
        <h2>Electronic signatures</h2>
        <p>Electronic signature images are not cryptographically bound to the document. Use the Digital Signature tool with your own certificate when tamper evidence is required.</p>
      </section>
      <section>
        <h2>Availability</h2>
        <p>We aim for high availability but the service is provided “as is”. Current status is shown on the Status page.</p>
      </section>
      <section>
        <h2>Termination</h2>
        <p>You can delete your account at any time from Settings. We may suspend accounts that breach these terms.</p>
      </section>
    </ProsePage>
  )
}
