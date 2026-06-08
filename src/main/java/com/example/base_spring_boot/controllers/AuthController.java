package com.example.base_spring_boot.controllers;

import com.example.base_spring_boot.models.dtos.req.LoginReq;
import com.example.base_spring_boot.models.dtos.req.RegisterReq;
import com.example.base_spring_boot.models.dtos.res.JwtRes;
import com.example.base_spring_boot.models.dtos.wrapper.DataRes;
import com.example.base_spring_boot.models.entities.RefreshToken;
import com.example.base_spring_boot.models.services.IAuthService;
import com.example.base_spring_boot.models.services.impl.RefreshTokenService;
import com.example.base_spring_boot.models.dtos.req.TokenRefreshRequest;
import com.example.base_spring_boot.models.dtos.res.TokenRefreshResponse;
import com.example.base_spring_boot.exceptions.TokenRefreshException;
import com.example.base_spring_boot.security.jwt.JwtUtils;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController
{
    @Autowired
    private RefreshTokenService refreshTokenService;

    private JwtUtils jwtUtils;
    private final IAuthService authService;

    /**
     * @param req LoginReq
     * @apiNote handle login with { username , password }
     */
    @PostMapping("/login")
    public ResponseEntity<?> handleLogin(@Valid @RequestBody LoginReq req)
    {
        // Gọi service login cũ
        JwtRes jwtRes = authService.login(req);

        // Lấy User từ authentication
        return ResponseEntity.status(HttpStatus.OK).body(
                DataRes.builder()
                        .status(HttpStatus.OK)
                        .code(200)
                        .data(jwtRes)
                        .build()
        );
    }

    /**
     * @param req RegisterReq
     * @apiNote handle register with { fullName , username , password }
     */
    @PostMapping("/register")
    public ResponseEntity<?> handleRegister(@Valid @RequestBody RegisterReq req)
    {
        authService.register(req);
        return ResponseEntity.status(HttpStatus.CREATED).body(
                DataRes.builder()
                        .status(HttpStatus.CREATED)
                        .code(201)
                        .data("Register successfully")
                        .build()
        );
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<DataRes> refreshToken(@RequestBody TokenRefreshRequest request) {
        String refreshTokenStr = request.getRefreshToken();

        return refreshTokenService.findByToken(refreshTokenStr)
                .map(refreshTokenService::verifyExpiration)
                .map(RefreshToken::getUser)
                .map(user -> {
                    String newAccessToken = jwtUtils.generateToken(user.getUsername());

                    TokenRefreshResponse response = new TokenRefreshResponse();
                    response.setAccessToken(newAccessToken);
                    response.setRefreshToken(refreshTokenStr);

                    DataRes dataRes = DataRes.builder()
                            .status(HttpStatus.OK)
                            .code(200)
                            .data(response)
                            .build();

                    return ResponseEntity.ok(dataRes);
                })
                .orElseThrow(() -> new TokenRefreshException("Refresh token is not in database!"));
    }

}