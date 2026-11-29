<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Http\Present;
use App\Services\ChunkedUploadService;
use Illuminate\Http\Request;

class ChunkedUploadController extends Controller
{
    public function init(Request $request, ChunkedUploadService $uploads)
    {
        $d = $request->validate(['name' => ['required', 'string', 'max:255'], 'size' => ['required', 'integer', 'min:1']]);

        return response()->json($uploads->init($request->user(), $d['name'], (int) $d['size']), 201);
    }

    public function show(Request $request, string $id, ChunkedUploadService $uploads)
    {
        return response()->json($uploads->status($request->user(), $id));
    }

    /** Raw request body = chunk bytes (Content-Type: application/octet-stream). */
    public function chunk(Request $request, string $id, int $index, ChunkedUploadService $uploads)
    {
        return response()->json($uploads->putChunk($request->user(), $id, $index, $request->getContent(true)));
    }

    public function complete(Request $request, string $id, ChunkedUploadService $uploads)
    {
        return response()->json(['data' => Present::file($uploads->complete($request->user(), $id))], 201);
    }

    public function destroy(Request $request, string $id, ChunkedUploadService $uploads)
    {
        $uploads->session($request->user(), $id);
        $uploads->discard($id);

        return response()->noContent();
    }
}
