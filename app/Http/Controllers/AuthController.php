<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Auth;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $request->validate([
            'name' =>  [
                'required',
                'string',
                'min:3',
                'max:20',
                'unique:users,name',
                'regex:/^\S+$/',
            ],
            'email' => 'required|email|unique:users,email',
            'display_name' => 'required|string',
            'password' => 'required|min:6',
        ]);

        $user = User::create([
            'name' => $request->name,
            'email' => $request->email,
            'display_name' => $request->display_name,
            'password' => Hash::make($request->password),
            'role' => 'admin',
        ]);

        return response()->json([
            'message' => 'Đăng ký thành công!',
            'user' => $user,
        ]);

    }

    public function login(Request $request)
    {
        $request->validate([
            'login' => 'required|string',
            'password' => 'required|min:6',
        ]);

        $login_type = filter_var($request->login, FILTER_VALIDATE_EMAIL) ? 'email' : 'name';

        if (!Auth::attempt([$login_type => $request->login, 'password' => $request->password])) {
            return response()->json(['message' => 'Thông tin đăng nhập không đúng!'], 401);
        }

        $user = Auth::user();
        $token = $user->createToken('react-app-token')->plainTextToken;

        return response()->json([
            'message' => 'Đăng nhập thành công!',
            'user' => $user,
            'token' => $token,
        ]);
    }
}
