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

    public MLPredictionService(String modelPath) throws Exception {

        // Load saved Random Forest model
        model = (Classifier) SerializationHelper.read(modelPath);

        // Create dataset structure matching training dataset
        ArrayList<Attribute> attributes = new ArrayList<>();

        attributes.add(new Attribute("url_length"));
        attributes.add(new Attribute("dot_count"));
        attributes.add(new Attribute("hyphen_count"));
        attributes.add(new Attribute("digit_count"));

        attributes.add(new Attribute(
                "has_https",
                Arrays.asList("0", "1")));

        attributes.add(new Attribute(
                "has_ip",
                Arrays.asList("0", "1")));

        attributes.add(new Attribute("suspicious_keyword_count"));
        attributes.add(new Attribute("subdomain_count"));

        attributes.add(new Attribute(
                "class",
                Arrays.asList("legitimate", "phishing")));

        datasetHeader = new Instances(
                "phishing_detection",
                attributes,
                0);

        datasetHeader.setClassIndex(8);

        System.out.println("Random Forest Model Loaded Successfully!");
    }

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

        // Class is unknown because we need a prediction
        instance.setMissing(8);

        // Predict class
        double prediction = model.classifyInstance(instance);

        return datasetHeader.classAttribute()
                .value((int) prediction);
    }
}