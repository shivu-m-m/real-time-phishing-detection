package com.phishing.service;

import java.util.ArrayList;
import java.util.Arrays;

import weka.classifiers.Classifier;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instance;
import weka.core.Instances;
import weka.core.SerializationHelper;

public class MLPredictionService {

    private Classifier model;
    private Instances datasetHeader;

    // Load the trained Random Forest model
    public MLPredictionService(String modelPath) throws Exception {

        model = (Classifier) SerializationHelper.read(modelPath);

        // Create dataset structure matching training dataset
        ArrayList<Attribute> attributes = new ArrayList<>();

        // Feature 1: URL Length
        attributes.add(new Attribute("url_length"));

        // Feature 2: Dot Count
        attributes.add(new Attribute("dot_count"));

        // Feature 3: Hyphen Count
        attributes.add(new Attribute("hyphen_count"));

        // Feature 4: Digit Count
        attributes.add(new Attribute("digit_count"));

        // Feature 5: HTTPS
        attributes.add(new Attribute(
                "has_https",
                Arrays.asList("0", "1")));

        // Feature 6: IP Address
        attributes.add(new Attribute(
                "has_ip",
                Arrays.asList("0", "1")));

        // Feature 7: Suspicious Keywords
        attributes.add(new Attribute("suspicious_keyword_count"));

        // Feature 8: Subdomain Count
        attributes.add(new Attribute("subdomain_count"));

        // Class Attribute
        attributes.add(new Attribute(
                "class",
                Arrays.asList("legitimate", "phishing")));

        // Create dataset
        datasetHeader = new Instances(
                "phishing_detection",
                attributes,
                0
        );

        // Set class index
        datasetHeader.setClassIndex(8);

        System.out.println("Random Forest Model Loaded Successfully!");
    }

    // Predict URL status
    public String predict(double[] features) throws Exception {

        if (features == null || features.length != 8) {

            throw new IllegalArgumentException(
                    "Exactly 8 features are required");
        }

        // Create new instance
        Instance instance = new DenseInstance(9);

        instance.setDataset(datasetHeader);

        // Set numeric features
        instance.setValue(0, features[0]);
        instance.setValue(1, features[1]);
        instance.setValue(2, features[2]);
        instance.setValue(3, features[3]);

        // Set nominal features
        instance.setValue(4, String.valueOf((int) features[4]));
        instance.setValue(5, String.valueOf((int) features[5]));

        // Set remaining numeric features
        instance.setValue(6, features[6]);
        instance.setValue(7, features[7]);

        // Class is unknown
        instance.setMissing(8);

        // Predict class
        double prediction = model.classifyInstance(instance);

        if (Double.isNaN(prediction)) {
            throw new Exception("Model could not predict the URL");
        }

        // Return prediction
        return datasetHeader.classAttribute()
                .value((int) prediction);
    }
}