<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Models\AuditLog;
use App\Models\Organisation;
use App\Models\OrganisationInvitation;
use App\Models\User;
use App\Models\Workspace;
use App\Notifications\OrganisationInvite;
use App\Services\AuditLogger;
use App\Services\PlanService;
use App\Services\ToolRegistry;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;

class OrganisationController extends Controller
{
    public const ROLES = ['owner', 'admin', 'member', 'viewer'];

    public function index(Request $request)
    {
        return response()->json(['data' => $request->user()->organisations()->get()
            ->map(fn ($o) => ['uuid' => $o->uuid, 'name' => $o->name, 'role' => $o->pivot->role])]);
    }

    public function store(Request $request, PlanService $plans)
    {
        $data = $request->validate(['name' => ['required', 'string', 'max:120']]);
        $user = $request->user();
        if (! ToolRegistry::planAllows($plans->planFor($user)->slug, 'business')) {
            throw new ApiException('Team organisations require the Business plan.', 'plan_required', 403, ['required_plan' => 'business']);
        }
        $org = DB::transaction(function () use ($user, $data) {
            $org = Organisation::create(['name' => strip_tags($data['name']), 'slug' => Str::slug($data['name']).'-'.Str::lower(Str::random(6)),
                'owner_id' => $user->id, 'billing_email' => $user->email]);
            $org->members()->create(['user_id' => $user->id, 'role' => 'owner', 'joined_at' => now()]);
            Workspace::create(['organisation_id' => $org->id, 'owner_id' => $user->id, 'name' => $org->name.' workspace', 'type' => 'team']);

            return $org;
        });
        AuditLogger::log('organisation.created', $org);

        return response()->json(['data' => ['uuid' => $org->uuid, 'name' => $org->name, 'role' => 'owner']], 201);
    }

    public function show(Request $request, string $uuid)
    {
        [$org, $role] = $this->membership($request, $uuid);

        return response()->json(['data' => [
            'uuid' => $org->uuid, 'name' => $org->name, 'role' => $role,
            'members' => $org->members()->with('user:id,name,email')->get()->map(fn ($m) => ['user_id' => $m->user_id,
                'name' => $m->user?->name, 'email' => $m->user?->email, 'role' => $m->role, 'joined_at' => $m->joined_at]),
            'invitations' => in_array($role, ['owner', 'admin'], true) ? $org->invitations()->whereNull('accepted_at')
                ->where('expires_at', '>', now())->get(['email', 'role', 'expires_at']) : [],
        ]]);
    }

    public function invite(Request $request, string $uuid)
    {
        [$org] = $this->membership($request, $uuid, ['owner', 'admin']);
        $data = $request->validate(['email' => ['required', 'email'], 'role' => ['required', 'in:admin,member,viewer']]);
        $email = Str::lower($data['email']);
        if ($org->users()->where('email', $email)->exists()) {
            throw new ApiException('That person is already a member.', 'conflict', 409);
        }
        $token = Str::random(48);
        $inv = $org->invitations()->create(['email' => $email, 'role' => $data['role'], 'token_hash' => hash('sha256', $token),
            'invited_by' => $request->user()->id, 'expires_at' => now()->addDays(7)]);
        Notification::route('mail', $email)->notify(new OrganisationInvite($org, $token, $request->user()->name));
        AuditLogger::log('organisation.member_invited', $org, ['email' => $email, 'role' => $data['role']]);

        return response()->json(['message' => 'Invitation sent.', 'expires_at' => $inv->expires_at], 201);
    }

    public function accept(Request $request, string $token)
    {
        $inv = OrganisationInvitation::where('token_hash', hash('sha256', $token))->whereNull('accepted_at')
            ->where('expires_at', '>', now())->first() ?? throw new ApiException('This invitation is invalid or has expired.', 'invalid_token', 404);
        $user = $request->user();
        if (Str::lower($user->email) !== $inv->email) {
            throw new ApiException('This invitation was sent to a different email address.', 'forbidden', 403);
        }
        $inv->organisation->members()->firstOrCreate(['user_id' => $user->id], ['role' => $inv->role, 'joined_at' => now()]);
        $inv->update(['accepted_at' => now()]);
        AuditLogger::log('organisation.member_joined', $inv->organisation);

        return response()->json(['data' => ['uuid' => $inv->organisation->uuid, 'name' => $inv->organisation->name, 'role' => $inv->role]]);
    }

    public function updateMember(Request $request, string $uuid, int $userId)
    {
        [$org] = $this->membership($request, $uuid, ['owner', 'admin']);
        $data = $request->validate(['role' => ['required', 'in:admin,member,viewer']]);
        $m = $org->members()->where('user_id', $userId)->firstOrFail();
        if ($m->role === 'owner') {
            throw new ApiException('The owner\'s role cannot be changed.', 'forbidden', 403);
        }
        $m->update(['role' => $data['role']]);
        AuditLogger::log('organisation.member_role_changed', $org, ['user_id' => $userId, 'role' => $data['role']]);

        return response()->noContent();
    }

    public function removeMember(Request $request, string $uuid, int $userId)
    {
        [$org, $role] = $this->membership($request, $uuid);
        $self = $userId === $request->user()->id;
        if (! $self && ! in_array($role, ['owner', 'admin'], true)) {
            throw new ApiException('Only organisation admins can remove members.', 'forbidden', 403);
        }
        $m = $org->members()->where('user_id', $userId)->firstOrFail();
        if ($m->role === 'owner') {
            throw new ApiException('The owner cannot be removed.', 'forbidden', 403);
        }
        $m->delete();
        User::where('id', $userId)->where('current_organisation_id', $org->id)->update(['current_organisation_id' => null]);
        AuditLogger::log('organisation.member_removed', $org, ['user_id' => $userId]);

        return response()->noContent();
    }

    public function switch(Request $request, string $uuid)
    {
        $user = $request->user();
        if ($uuid === 'personal') {
            $user->update(['current_organisation_id' => null]);
        } else {
            [$org] = $this->membership($request, $uuid);
            $user->forceFill(['current_organisation_id' => $org->id])->save();
        }

        return response()->json(['user' => Present::user($user->fresh())]);
    }

    public function activity(Request $request, string $uuid)
    {
        [$org] = $this->membership($request, $uuid, ['owner', 'admin']);

        return response()->json(Present::paginated(AuditLog::where('organisation_id', $org->id)->with('user:id,name,email')->latest('id')->paginate(50),
            fn ($l) => ['action' => $l->action, 'actor' => $l->user?->name, 'user' => $l->user ? ['name' => $l->user->name] : null, 'subject' => $l->subject_type, 'ip' => $l->ip, 'created_at' => $l->created_at]));
    }

    /** @return array{0: Organisation, 1: string} */
    private function membership(Request $request, string $uuid, ?array $roles = null): array
    {
        $org = Organisation::where('uuid', $uuid)->first() ?? throw new ApiException('Organisation not found.', 'not_found', 404);
        $role = $request->user()->roleIn($org);
        if (! $role) {
            throw new ApiException('Organisation not found.', 'not_found', 404);
        }
        if ($roles && ! in_array($role, $roles, true)) {
            throw new ApiException('You do not have permission to manage this organisation.', 'forbidden', 403);
        }

        return [$org, $role];
    }
}
