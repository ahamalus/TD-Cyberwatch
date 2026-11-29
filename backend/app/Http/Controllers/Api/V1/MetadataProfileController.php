<?php

namespace App\Http\Controllers\Api\V1;

use App\Exceptions\ApiException;
use App\Http\Controllers\Controller;
use App\Models\MetadataProfile;
use Illuminate\Http\Request;

class MetadataProfileController extends Controller
{
    private function rules(): array
    {
        return ['name' => ['required', 'string', 'max:120'], 'type' => ['required', 'in:edit,sanitise'],
            'set_fields' => ['nullable', 'array'], 'remove_fields' => ['nullable', 'array'], 'keep_fields' => ['nullable', 'array'],
            'removal_mode' => ['nullable', 'in:all,gps,author,device,software']];
    }

    public function index(Request $request)
    {
        return response()->json(['data' => MetadataProfile::where('user_id', $request->user()->id)->latest()->get()]);
    }

    public function store(Request $request)
    {
        $p = MetadataProfile::create($request->validate($this->rules()) + ['user_id' => $request->user()->id,
            'organisation_id' => $request->user()->current_organisation_id]);

        return response()->json(['data' => $p], 201);
    }

    public function update(Request $request, string $uuid)
    {
        $p = $this->find($request, $uuid);
        $p->update($request->validate($this->rules()));

        return response()->json(['data' => $p]);
    }

    public function destroy(Request $request, string $uuid)
    {
        $this->find($request, $uuid)->delete();

        return response()->noContent();
    }

    private function find(Request $request, string $uuid): MetadataProfile
    {
        return MetadataProfile::where('uuid', $uuid)->where('user_id', $request->user()->id)->first()
            ?? throw new ApiException('Profile not found.', 'not_found', 404);
    }
}
