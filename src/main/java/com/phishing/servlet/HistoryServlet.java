package com.phishing.servlet;

import java.io.IOException;
import java.util.List;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.phishing.dao.HistoryDAO;
import com.phishing.module.ScanHistory;

public class HistoryServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    private HistoryDAO historyDAO;

    @Override
    public void init() throws ServletException {
        historyDAO = new HistoryDAO();
    }

    @Override
    protected void doGet(
            HttpServletRequest request,
            HttpServletResponse response)
            throws ServletException, IOException {

        List<ScanHistory> historyList = null;
		try {
			historyList = historyDAO.getAllScanHistory();
		} catch (Exception e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}

        request.setAttribute("historyList", historyList);

        request.getRequestDispatcher("/history.jsp")
               .forward(request, response);
    }
}