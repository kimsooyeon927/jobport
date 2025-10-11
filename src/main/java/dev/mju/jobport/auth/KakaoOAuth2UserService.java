package dev.mju.jobport.auth;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class KakaoOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {

    private final DefaultOAuth2UserService delegate = new DefaultOAuth2UserService();

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        OAuth2User oauth2User = delegate.loadUser(userRequest);
        Map<String, Object> attr = oauth2User.getAttributes();

        // id
        Object idObj = attr.get("id");
        String id = idObj == null ? null : String.valueOf(idObj);

        // properties, kakao_account는 중첩됨
        Map<String, Object> properties = (Map<String, Object>) attr.get("properties");
        Map<String, Object> kakaoAccount = (Map<String, Object>) attr.get("kakao_account");

        String nickname = properties != null ? (String) properties.get("nickname") : null;
        String email = kakaoAccount != null ? (String) kakaoAccount.get("email") : null;

        // 내부에서 쓸 간단한 attributes 맵
        Map<String, Object> mapped = new HashMap<>();
        mapped.put("id", id);
        mapped.put("nickname", nickname);
        mapped.put("email", email);

        Set<GrantedAuthority> authorities = new HashSet<>(oauth2User.getAuthorities());
        return new DefaultOAuth2User(authorities, mapped, "id");
    }
}
