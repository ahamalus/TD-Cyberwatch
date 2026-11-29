<?php

namespace App\Notifications;

use App\Models\SignatureRequest;
use App\Models\SignatureRequestSigner;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class SignatureRequested extends Notification
{
    public function __construct(public SignatureRequest $req, public SignatureRequestSigner $signer, public string $token) {}

    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $url = rtrim(config('metastudio.frontend_url'), '/').'/sign/'.$this->token;

        return (new MailMessage)->subject('Signature requested: '.$this->req->title)
            ->greeting('Hello '.$this->signer->name.',')
            ->line(($this->req->owner?->name ?? 'Someone').' has asked you to sign "'.$this->req->title.'".')
            ->when($this->req->message, fn ($m) => $m->line($this->req->message))
            ->action('Review and sign', $url)
            ->line('This link is personal to you. Do not forward it.');
    }
}
