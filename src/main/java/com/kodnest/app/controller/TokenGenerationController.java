package com.kodnest.app.controller;

import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.JwtParserBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@RestController
@RequestMapping("/api")
public class TokenGenerationController {

	private final SecretKey SIGNING_KEY = Keys.secretKeyFor(SignatureAlgorithm.HS512);
	
	@GetMapping("/generate")
	public String addTokenToClint(@RequestParam String username, @RequestParam String role, HttpServletResponse response) {
		String token = generateToken(username, role);
		Cookie cookie = new Cookie("authToken", token);
		cookie.setMaxAge(3600);
		cookie.setHttpOnly(true);
		cookie.setSecure(false);
		cookie.setPath("/");
		response.addCookie(cookie);
		response.addHeader("Set-Cookie", String.format("authToken=%s; HttpOnly; Path=/; Max-Age=3600; SameSite=None", token));
		response.setStatus(HttpServletResponse.SC_OK);
		return "Cookie Added Successfuly";
	}
	
	public String generateToken(String username, String role) {
		JwtBuilder builder = Jwts.builder();
		builder.setSubject(username);
		builder.claim("role", role);
		builder.setIssuedAt(new Date());
		builder.setExpiration(new Date(System.currentTimeMillis() + 3600000));
		builder.signWith(SIGNING_KEY);
		String token = builder.compact();
		return token;
	}
	
	@PostMapping("/validate")
	public String tokenValidation(HttpServletRequest request) {
		Cookie tokens[] = request.getCookies();
		Cookie cookie = tokens[0];
		String authToken = cookie.getAttribute("authToken");
		
		JwtParserBuilder jwtb = Jwts.parserBuilder();
		jwtb.setSigningKey(SIGNING_KEY);
		JwtParser jp = jwtb.build();
		Jws<Claims> jws = jp.parseClaimsJws(authToken);
		Claims claims = jws.getBody();
		
		String username = claims.getSubject();
		String role = (String) claims.get("role");
		return username + " " + role;
	}
}
