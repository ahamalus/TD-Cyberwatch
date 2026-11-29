<?php

namespace App\Notifications;

use App\Models\Organisation;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class OrganisationInvite extends Notification
{
    public function __construct(public Organisation $org, public string $token, public string $inviter) {}

    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $url = rtrim(config('metastudio.frontend_url'), '/').'/invitations/'.$this->token;

        return (new MailMessage)->subject("You're invited to {$this->org->name} on TrustData MetaStudio")
            ->line("{$this->inviter} invited you to join {$this->org->name}.")
            ->action('Accept invitation', $url)
            ->line('This invitation expires in 7 days.');
    }
}
