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

        // 1. Get URL from frontend
        String inputURL = request.getParameter("urlInput");

        // 2. Get ML model path
        String modelPath = getServletContext().getRealPath(
                "/WEB-INF/models/phishing_model.model"
        );

        // 3. Analyze URL using Rule-Based + Machine Learning
        URL scanResult = ScanURLService.analyzeURL(
                inputURL,
                modelPath
        );

        // 4. Send result to JSP
        request.setAttribute("scanResult", scanResult);

        // 5. Forward to result page
        request.getRequestDispatcher("/result.jsp")
               .forward(request, response);
    }
}