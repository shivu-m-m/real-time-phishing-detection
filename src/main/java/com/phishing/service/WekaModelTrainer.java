package com.phishing.service;

import java.io.File;

import weka.classifiers.Evaluation;
import weka.classifiers.trees.RandomForest;
import weka.core.Instances;
import weka.core.SerializationHelper;
import weka.core.Attribute;
import weka.core.converters.ConverterUtils.DataSource;

public class WekaModelTrainer {

    public static void main(String[] args) {

        try {
            // Load ARFF dataset
            String datasetPath = args.length > 0 ? args[0] : "phishing_dataset.arff";

            DataSource source = new DataSource(datasetPath);
            Instances dataset = source.getDataSet();

            // Set class attribute
            dataset.setClassIndex(dataset.numAttributes() - 1);

            Attribute classAttribute = dataset.classAttribute();
            int smallestClass = Integer.MAX_VALUE;
            for (int i = 0; i < classAttribute.numValues(); i++) {
                int count = (int) dataset.attributeStats(dataset.classIndex())
                        .nominalCounts[i];
                if (count < 2) {
                    throw new IllegalArgumentException(
                            "At least two examples per class are required for cross-validation");
                }
                smallestClass = Math.min(smallestClass, count);
            }

            if (smallestClass < 100) {
                System.err.println("WARNING: only " + smallestClass
                        + " examples in the smallest class; model quality will be unreliable. "
                        + "Use at least 100 representative, independently labeled examples per class.");
            }

            // Stratified folds preserve class balance; cap folds so each fold
            // has examples from both classes.
            int folds = Math.min(10, smallestClass);
            Instances evaluationData = new Instances(dataset);
            evaluationData.randomize(new java.util.Random(1));
            evaluationData.stratify(folds);

            // Create Random Forest model
            RandomForest rf = new RandomForest();
            rf.setNumIterations(300);
            rf.setSeed(1);

            // Estimate performance using stratified cross-validation.
            Evaluation evaluation = new Evaluation(dataset);
            evaluation.crossValidateModel(rf, evaluationData, folds,
                    new java.util.Random(1));

            System.out.println(evaluation.toSummaryString());
            System.out.println(evaluation.toClassDetailsString());
            System.out.println(evaluation.toMatrixString());

            // Train the final production model on all available rows only
            // after the cross-validation estimate has been computed.
            rf.buildClassifier(dataset);
            System.out.println("Final model trained on " + dataset.numInstances() + " rows.");

            // Save trained model
            String modelPath = args.length > 1 ? args[1] : "phishing_model.model";

            SerializationHelper.write(modelPath, rf);

            System.out.println("Model Saved Successfully!");
            System.out.println("Model Location: "
                    + new File(modelPath).getAbsolutePath());

        } catch (Exception e) {
            System.err.println("Model training failed: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
