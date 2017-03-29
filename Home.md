```java
package com.gleasy.library.loginfilter;


import java.io.IOException;
import java.io.OutputStream;
import java.util.HashMap;
import java.util.Map;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.util.AntPathMatcher;

import com.gleasy.library.loginfilter.consts.GSessionKey;
import com.gleasy.library.session.GSessionWrapper;
import com.gleasy.util.JsonUtil;
import com.gleasy.util.Util;

public class AuthCheckFilter implements Filter {
	private String errUrl;
	private static String gseLoginUserIdKey;
	
	private String dealNotPassReqMethod;
	private String authStatusKey ; 
	private String[] ajaxPatters;
	
	private static Log logger = LogFactory.getLog(AuthCheckFilter.class);
	@Override
	public void init(FilterConfig filterConfig) throws ServletException {
		
		String ajaxPattersinput = filterConfig.getInitParameter("ajaxPatters");
		if (ajaxPattersinput != null) {
			ajaxPatters = ajaxPattersinput.split(",");
		}
		
		String ctxpath = filterConfig.getServletContext().getContextPath();
		if(StringUtils.isEmpty(filterConfig.getInitParameter("errUrl"))){
			this.errUrl = ctxpath + filterConfig.getInitParameter("errUrl");
		}else{
			this.errUrl = ctxpath + "/forbidden.html";
		}
		
		this.dealNotPassReqMethod = filterConfig.getInitParameter("dealNotPassReqMethod");
		if(StringUtils.isEmpty(this.dealNotPassReqMethod)){
			this.dealNotPassReqMethod = "redirect";
		}
		
		gseLoginUserIdKey = filterConfig.getInitParameter("gseLoginUserIdKey");
		if(StringUtils.isEmpty(gseLoginUserIdKey)){
			gseLoginUserIdKey = GSessionKey.SESSION_MUSER;
		}
		
		this.authStatusKey = filterConfig.getInitParameter("authStatusKey");
		if(StringUtils.isEmpty(this.authStatusKey)){
			this.authStatusKey = "authStatus";
		}
	}
	
	

	@Override
	public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException,
			ServletException {
		HttpServletRequest req = (HttpServletRequest) request;
		HttpServletResponse resp = (HttpServletResponse) response;
		String pathToCheck = StringUtils.trimToEmpty(req.getContextPath()) +  StringUtils.trimToEmpty(req.getServletPath()) + StringUtils.trimToEmpty(req.getPathInfo());
		
		GSessionWrapper session = getGSession(req, true);
		Map<String, Boolean> authResMap = getOwnerResPath(session);
		
		if(authResMap != null && !isCheckPass(pathToCheck, authResMap)){
			if("redirect".equalsIgnoreCase(dealNotPassReqMethod)){
				redirect(req, resp);
			}else if("returnJson".equalsIgnoreCase(dealNotPassReqMethod)){
				returnJson(ACCESS_FORBIDDEN,resp);
			}else if("setFlag".equalsIgnoreCase(dealNotPassReqMethod)){
				req.setAttribute(authStatusKey, ACCESS_FORBIDDEN);
				chain.doFilter(request, response);
			}else if("mix".equalsIgnoreCase(dealNotPassReqMethod)){
				if(isAjaxUrl(pathToCheck)){
					returnJson(ACCESS_FORBIDDEN,resp);
				}else{
					redirect(req, resp);
				}
			}
		}else{
			if("setFlag".equalsIgnoreCase(dealNotPassReqMethod)){
				req.setAttribute(authStatusKey, 0);
			}
			chain.doFilter(request, response);
		}
	}
	
	public static boolean isCheckPass(String pathToCheck ,Map<String, Boolean> authResMap){
		boolean result = true;
		if(Boolean.FALSE.equals(authResMap.get(StringUtils.trim(pathToCheck)))){
			result = false;
		}
		return result;
	}
	
	public static Map<String, Boolean> getOwnerResPath(GSessionWrapper session){
		String userinfo = session.getAttribute(gseLoginUserIdKey);
		
		LoginManagerInfo loginManagerInfo = null;
		Map<String, Boolean> result = null;
		
		if(!StringUtils.isEmpty(userinfo)){
			//已登录才进行转换
			try {
				loginManagerInfo = JsonUtil.readValue(userinfo, LoginManagerInfo.class);
				result = loginManagerInfo.getAuthResMap();
			} catch (Exception e) {
				logger.error(" json util err! ", e);
				throw new RuntimeException(" json util err! ", e);
			}
		}
		
		
		return result;
	}
	
	private void redirect(HttpServletRequest req, HttpServletResponse resp) throws IOException{
		String location = errUrl;
		resp.sendRedirect(location);
	}
	
	private void returnJson(Integer status, HttpServletResponse resp){
		Map<String,Object> map = new HashMap<String,Object>();
		map.put("status", status);
		map.put("description", " sorry, forbidden! ");
		try {
			resp.setStatus(HttpServletResponse.SC_OK);
			resp.addHeader("charset", "utf-8");
			OutputStream os = resp.getOutputStream();
			os.write(JsonUtil.toJson(map).getBytes("utf-8"));
			os.flush();
			os.close();
		} catch (Exception e) {
			e.printStackTrace();
		}
	}

	@Override
	public void destroy() {

	}

	
	
	private boolean isAjaxUrl(String url){
		AntPathMatcher pathMatcher = new AntPathMatcher();
		if (Util.isEmpty(ajaxPatters)) {
			return false;
		}
		for (String path : ajaxPatters) {
			if (StringUtils.equals(path, url)) {
				return true;
			} else if (pathMatcher.isPattern(path) && pathMatcher.match(path, url)) {
				return true;
			}
		}
		return false;
	}
	
	private GSessionWrapper getGSession(HttpServletRequest request, boolean create) {
		return GSessionWrapper.getCurrentGSession(request, create);
	}
	
	
	public static final Integer ACCESS_FORBIDDEN = 20;

}
```
Welcome to the shadowsocks-libev wiki!
