<?php

namespace App\Notifications;

use App\Models\ProcessingJob;
use Illuminate\Notifications\Notification;

class JobFinished extends Notification
{
    public function __construct(public ProcessingJob $job) {}

    public function via(object $notifiable): array
    {
        return ['database'];
    }

    public function toArray(object $notifiable): array
    {
        return ['type' => 'job', 'title' => $this->job->status === 'completed' ? 'Processing complete' : 'Processing failed', 'job_uuid' => $this->job->uuid, 'tool' => $this->job->tool_slug, 'status' => $this->job->status,
            'message' => $this->job->status === 'completed' ? 'Your file is ready.' : ($this->job->error_message ?? 'Processing failed.')];
    }
}
