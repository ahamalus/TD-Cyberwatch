<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Models\SupportTicket;
use Illuminate\Http\Request;

class SupportController extends Controller
{
    public function index(Request $request)
    {
        return response()->json(['data' => SupportTicket::where('user_id', $request->user()->id)->latest('id')->get(['uuid', 'subject', 'category', 'status', 'priority', 'created_at', 'updated_at'])]);
    }

    public function store(Request $request)
    {
        $d = $request->validate(['subject' => ['required', 'string', 'max:200'], 'category' => ['nullable', 'in:general,billing,technical,security,account,feature'],
            'body' => ['required', 'string', 'max:10000']]);
        $t = SupportTicket::create(['user_id' => $request->user()->id, 'subject' => strip_tags($d['subject']), 'category' => $d['category'] ?? 'general']);
        $t->messages()->create(['user_id' => $request->user()->id, 'body' => strip_tags($d['body'])]);

        return response()->json(['data' => $this->present($t)], 201);
    }

    public function show(Request $request, string $uuid)
    {
        return response()->json(['data' => $this->present(SupportTicket::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail())]);
    }

    public function reply(Request $request, string $uuid)
    {
        $t = SupportTicket::where('uuid', $uuid)->where('user_id', $request->user()->id)->firstOrFail();
        $d = $request->validate(['body' => ['required', 'string', 'max:10000']]);
        $t->messages()->create(['user_id' => $request->user()->id, 'body' => strip_tags($d['body'])]);
        $t->update(['status' => 'open']);

        return response()->json(['data' => $this->present($t->fresh())]);
    }

    public static function presentTicket(SupportTicket $t): array
    {
        return ['uuid' => $t->uuid, 'subject' => $t->subject, 'category' => $t->category, 'status' => $t->status, 'priority' => $t->priority,
            'user' => $t->user?->only(['id', 'name', 'email']), 'created_at' => $t->created_at,
            'messages' => $t->messages()->with('user:id,name')->orderBy('id')->get()->map(fn ($m) => ['body' => $m->body, 'is_staff' => $m->is_staff,
                'author' => $m->user?->name, 'author_name' => $m->user?->name, 'created_at' => $m->created_at])];
    }

    private function present(SupportTicket $t): array
    {
        return self::presentTicket($t);
    }
}
