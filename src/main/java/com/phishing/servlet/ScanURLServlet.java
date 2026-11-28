package com.phishing.servlet;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.phishing.module.URL;
import com.phishing.service.ScanURLService;

@WebServlet("/scan")
public class ScanURLServlet extends HttpServlet {

    @Override
    protected void doPost(
            HttpServletRequest request,
            HttpServletResponse response)
            throws ServletException, IOException {

        request.setCharacterEncoding("UTF-8");

        response.setContentType("text/html;charset=UTF-8");

        // Get URL from frontend

        String inputURL = request.getParameter("urlInput");

        // Analyze URL

        URL result = ScanURLService.analyzeURL(inputURL);

        // Send result to JSP

        request.setAttribute("scanResult", result);

        // Forward to result page

        request.getRequestDispatcher("/result.jsp")
               .forward(request, response);
    }
}